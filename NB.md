# NB — ADC Monitor shellcode debugging notes

Working notes for flashing/debugging the `adc-monitor` shellcode on the PY32F030
(8KB SRAM part) via the CMSIS-DAP probe + `flash_and_run.py` + probe-rs.

Probe ID used here:
`20b7:9db1:C3-20240303T140559Z:1:0`, chip `py32f030x8`, SWD @ 1000 kHz.

---

## TL;DR lessons (read this first)

2. **`probe-rs read` (non-invasive) is the source of truth for liveness, NOT
   GDB `interrupt`/`detach`.** The probe-rs GDB stub on this Armv6-M target is
   flaky: it refuses APB/SCB reads (`Cannot access memory at 0x4000xxxx` /
   `0xE000EDxx`) and its halt+detach can fail to cleanly resume free-run. That
   produced a *false* "adc_isr_count stuck at 9" — read via `probe-rs read` the
   same counter was happily climbing at 10 Hz.

3. After reflashing, the chip needs a real **reset** (re-run preamble + copy
   stub) before RAM reflects the new image. `flash_and_run.py`'s trailing `c`
   resumes whatever state the core was in; if it was mid-fault it just resumes
   the fault. Do `monitor reset` (or `probe-rs reset`) to re-copy.

---

## Memory map (8KB SRAM part, this build)

| Region | Address |
|---|---|
| SRAM | `0x20000000` – `0x20002000` (8KB) |
| Linker RAM region (`shellcode.ld`) | `0x20000A00`, LENGTH 3K → ends `0x20001600` |
| `.text` load / RAM entry | `0x20000A00` |
| Stack pointer (set in entry stub) | `0x20002000` (grows down) |
| `ram_vector_table` (48 entries, aligned 256) | `0x20001200` (1804-byte build) |

Boot chain (flash): vector table (192B) + preamble (136B, `--init-clocks`) +
copy stub (64B) + shellcode. Reset vector → preamble → falls into copy stub →
copies `.text` to `0x20000A00` → branches to RAM entry. All non-reset vectors
point at an inert trap (`b .`, spin) at the end of the stub.

**Stale-image failure mode:** if the copy-stub `count` literal is larger than
the current `.text`, the copy overruns past `.text` into `ram_vector_table` /
`adc_buffer`, execution runs into clobbered RAM → HardFault during init
(`adc_isr_count` never leaves 0). Confirm the copy count matches the build.

---

## Key BSS symbol addresses (read these to inspect state)

Get current addresses with:
```
arm-none-eabi-nm shellcode.elf | grep -E 'adc_isr_count|adc_buffer|adc_last_value|adc_buffer_index|sleep_'
```
For the 1804-byte PWM+deep-sleep build they were:

| Symbol | Addr | Width |
|---|---|---|
| `ram_vector_table` | `0x20001200` | 48 words |
| `sleep_state` | `0x200012c0` | u8 |
| `sleep_requested` | `0x200012c1` | u8 |
| `adc_range_state` | `0x200012c2` | u8 |
| `adc_isr_count` | `0x200012c4` | u32 |
| `adc_last_value` | `0x200012c8` | u16 |
| `adc_buffer_index` | `0x200012ca` | u16 |
| `adc_buffer` | `0x200012cc` | 128 × u16 |

(In the older 1128-byte build these sit ~`0x500` lower, BSS at `0x20000f00`.)

---

## Useful commands

### Start the probe-rs GDB server (needed by flash_and_run.py)
`flash_and_run.py` talks GDB-RSP to a server on `127.0.0.1:1337`; it does NOT
drive the probe directly. If it's not listening you get
`ConnectionRefusedError: [Errno 61] Connection refused`.
```
probe-rs gdb \
  --probe 20b7:9db1:C3-20240303T140559Z:1:0 \
  --protocol=swd --speed=1000 \
  --gdb-connection-string 127.0.0.1:1337 \
  --chip=py32f030x8 &
```
(`init.sh` runs essentially this.) The stub is a one-client server: a pyrsp
disconnect resets it, so restart between flashes.

### Flash the current build (with verify)
```
python3 ../shellcode-bootloader/flash_and_run.py --init-clocks shellcode.elf --verify --reset-first
```
Check the printed `Binary: NNNN bytes` matches your expected size
(1128 = old no-PWM build, 1804 = PWM + deep-sleep build). If it says
`build/shellcode.elf`, you're flashing the stale copy.

### Non-invasive state reads (PREFER THIS — RAM and peripherals)
probe-rs CLI reads work for both RAM and peripheral space and don't wedge the
core. Inline the full command — wrapping the flags in a shell var breaks arg
parsing.
```
# adc_isr_count, twice ~3s apart -> should climb ~10/sec
probe-rs read --probe 20b7:9db1:C3-20240303T140559Z:1:0 --protocol swd --speed 1000 --chip py32f030x8 b32 0x200012c4 1
# ring buffer (8 × u16)
probe-rs read --probe 20b7:9db1:C3-20240303T140559Z:1:0 --protocol swd --speed 1000 --chip py32f030x8 b16 0x200012cc 8
```

### Reset + run via probe-rs (avoids GDB run-control)
```
probe-rs reset --probe 20b7:9db1:C3-20240303T140559Z:1:0 --protocol swd --speed 1000 --chip py32f030x8
```

### Inspect the flashed image / copy stub
```
arm-none-eabi-readelf -S shellcode.elf | grep -E '\.text|\.bss'   # check no overlap
arm-none-eabi-objcopy -O binary shellcode.elf /tmp/x.bin && wc -c < /tmp/x.bin
# rebuild byte-identical debug ELF with matching source paths:
arm-none-eabi-gcc -mcpu=cortex-m0plus -mthumb -O2 -g -ffunction-sections \
  -fdata-sections -nostdlib -nostartfiles -T shellcode.ld shellcode_template.c -o /tmp/dbg.elf
```
The copy-stub literal pool (dst / src / **count** / entry) lives right after the
stub in flash (~`0x08000160` with `--init-clocks`). The `count` word must equal
the `.text` size of the build you intend to run.

---

## Peripheral register cheat-sheet (PY32F030, this app)

Read with `probe-rs read ... b32 <addr> 1`.

| Reg | Addr | Healthy value (running) |
|---|---|---|
| RCC_CR | `0x40021000` | `0x00000500` (HSION+HSIRDY) |
| RCC_CFGR | `0x40021008` | `0x00000000` (SW/SWS = HSI) |
| RCC_ICSCR | `0x40021004` | HSI_FS field = 24MHz + factory trim |
| TIM3_CR1 | `0x40000400` | `0x1` (CEN) |
| TIM3_DIER | `0x4000040C` | `0x1` (UIE) |
| TIM3_SR | `0x40000410` | UIF (bit0) toggles; CCxIF noise OK |
| TIM3_CNT | `0x40000424` | counting 0..99 |
| TIM3_PSC | `0x40000428` | `0x5dbf` = 23999 → 1kHz tick |
| TIM3_ARR | `0x4000042C` | `0x63` = 99 → 10 Hz |
| ADC_ISR | `0x40012400` | EOC/EOS flags toggling |
| ADC_CR | `0x40012408` | `0x5` = ADEN\|ADSTART (converting) |
| ADC_CFGR1 | `0x4001240C` | `0x3003` (CONT\|DMAEN\|DMACFG\|OVRMOD) |
| DMA_ISR | `0x40020000` | `0x7` GIF/TCIF/HTIF |
| DMA_CCR1 | `0x40020008` | `0x5a1` (EN, MINC, CIRC, 16-bit) |
| DMA_CNDTR1 | `0x4002000C` | counts down, wraps 128 (advancing = ADC alive) |
| NVIC_ISER | `0xE000E100` | bit16 set = TIM3_IRQn(16) enabled |

IRQ numbers: DMA1_Ch1=9, ADC_COMP=12, TIM1_BRK_UP=13, **TIM3=16**.

---

## Liveness checklist (is the firmware actually running?)

1. `adc_isr_count` (`0x200012c4`) climbs ~10/sec across two spaced `probe-rs read`s.
2. `DMA_CNDTR1` (`0x4002000C`) is changing (ADC + DMA alive).
3. `sleep_state` (`0x200012c0`) == 0 (not in stop mode).
4. Core not in a fault: a GDB `interrupt` shows `IPSR == 0` (thread mode);
   `IPSR == 3` = HardFault (parked in the inert trap at the stub).
   - Decode `$xpsr & 0x1ff` for the exception number.

If `adc_isr_count` is pinned at 0 → faulting during init (before TIM3). If
pinned at a small constant only when sampled via GDB but climbing via
`probe-rs read` → it's the GDB-stub artifact, firmware is fine.

---

## Known static-review items (separate from the flashing bug)

- `iwdg_kick()` is a **no-op** (body commented out). If option bytes set IWDG
  hardware-start, nothing feeds it. Also the cause of the SWD-halt resets
  documented in `WATCHDOG_ISSUE.md`.
- VREFINT channel mismatch: `ADC_USES_VREFINT=1` and comments say CH11, but
  `ADC_CHSELR_MASK=0x1304` selects CH12. Harmless while the battery path
  (`DEEP_SLEEP_BATTERY_MV`) is disabled; wrong VCC derivation if enabled.
- Deep sleep is armed: `DEEP_SLEEP_TIMEOUT_TICKS=288000` (~8h at 10 Hz). The
  `enter_deep_sleep()` / stop-mode + EXTI-on-PA2 path is the riskiest code; set
  to 0 to compile it out if you don't want it.

---

## 2026-07-05 — deep-sleep debugging session (two bugs + one hardware casualty)

1. **ADC DMA-request wedge (fixed).** After `enter_deep_sleep()` disables the
   ADC and gates its clock, re-init restores conversions but the ADC never
   issues DMA requests again (DR overruns, OVR set, ring buffer frozen →
   firmware sees stale "switch LOW" forever, LED dead after wake). OVR clear /
   DMAEN toggle / full ADEN cycle don't help; mem2mem proved the DMA engine
   fine. Fix: pulse `RCC->APBRSTR2_ADCRST` at the top of `adc_init()`.
2. **LPR stop mode never wakes (fixed).** With `PWR_CR1 LPR|VOS` set, true
   stop is unwakeable via EXTI (POR only). DBG_STOP=1 masks this — SWIER wake
   tests pass under debug. Fix: plain stop on main regulator (LPR line
   commented out with warning).
3. Sleep timeout is now an **inactivity timer**: a dedicated `inactivity_ticks`
   counter (u32) increments each TIM3 tick and zeroes on any range-state
   change, so sleep hits N hours after last switch use, not absolute uptime.
   `adc_isr_count` stays a pure uptime/buffer-primed counter. New SWD symbols:
   `sleep_prev_range`, `inactivity_ticks`.
4. Board note: nRST is not wired — BMP `hard_srst` is a no-op; in true stop
   SWD is dead (`swdp_scan` → "Failed") until power cycle or EXTI wake. To
   debug sleep set DBG_STOP=1 during the awake window (needs RCC DBGEN,
   see py32tools `enable_debug_clock()`).
5. One bd0053 unit has a dead main-LED output stage (PB3 measured hard low
   with LED dark — pFET/LED/power-path failure, not firmware).

---

## 2026-07-25 — ADC wedge state can live in the DMA block; ADCRST alone insufficient

Symptom: `adc_wedge_count` climbing in lockstep with `adc_isr_count` (one
recovery per TIM3 tick, for hours), `adc_last_value` frozen at stale
"switch LOW". Live registers: `ADC_CR=0x5` (converting), `ADC_ISR=0x1E`
(EOC|EOS|OVR latched), `DMA_CNDTR1` parked at 128 across repeated reads,
`DMA_ISR` never re-sets after an IFCR clear — i.e. after every full
ADCRST + re-init + ADSTART the ADC converts but issues **zero** DMA
requests, and OVR relatches within one scan group.

Diagnosis via `adc-live peek/poke` (no halt):
- IFCR clear + 500 ms wait → `DMA_ISR` stays 0: not "one lap then dies",
  requests are dead from the start of every recovery.
- OVR clear alone → no effect (as before).
- **`RCC_AHBRSTR` DMARST pulse (poke 0x40021028 = 1, then 0) → next
  firmware recovery succeeded instantly**: CNDTR advancing, OVR gone,
  `adc_wedge_count` frozen, live values back (switch read HIGH again).

Conclusion: the disable/clock-gate wedge can latch on the **DMA side of the
ADC request/EOT handshake**, which APB ADCRST does not reach. Once latched
there, the runtime recovery (ADCRST-only) spins forever. Fix: `adc_init()`
now pulses AHB `DMARST` alongside `ADCRST` before reconfiguring the channel
(only DMA CH1 is in use, so block reset is safe). Template + regenerated
artifacts updated (3029 bytes); BSS symbol addresses unchanged vs the
previously injected build, so `adc-live --elf shellcode.elf query` remains
valid against the running board. Running board was unwedged live via the
SWD DMARST poke; the rebuilt shellcode needs re-injecting for the fix to
apply autonomously next time.

Also noted: `post_wake_resume()` resets `adc_isr_count` but not
`adc_wedge_count` (intentional: cumulative diagnostic), which is why the
wedge count can exceed the tick count after sleep cycles.

Follow-up: wedge counters split into attempts vs successes. `adc_wedge_count`
is now *consecutive recovery attempts in the current episode* (0 = healthy;
stuck >0 across ticks = recovery failing, the pre-DMARST mode) and new
`adc_recovery_count` increments once when an attempt holds for a full tick
(OVR still clear), at which point wedge_count zeroes. `adc-live query`
prints both. NOTE: the extra BSS word shifted symbol addresses by 4 vs the
injected build — query the currently running board with
`--elf shellcode.elf.running-bak` until the new shellcode is injected.
