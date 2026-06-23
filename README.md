# it's-a-flashlight

ADC-driven GPIO/PWM controller for the [PY32F030](https://www.puyasemi.com/)
(Cortex-M0+, 8 KB SRAM) — generated as position-independent ARM Thumb
**shellcode** and injected into RAM over SWD, no on-chip flash programming
required.

The firmware continuously samples one or more ADC channels, classifies the
voltage on a "range" channel into **LOW / MID / HIGH** bands, and drives output
GPIOs (or TIM1 PWM channels) accordingly — e.g. a switch position selecting
off / dim / bright on a flashlight. State lives in a RAM ring buffer that host
tools can read non-invasively while the core keeps running.

## How it works

The generator (`adc_monitor_generator.py`) emits a small self-contained image:

1. **ADC** runs free-running, multi-channel scan mode (optionally including the
   internal VREFINT channel for VCC derivation).
2. **DMA** copies conversions into a 128-sample ring buffer (256 bytes of RAM).
3. A **TIM3 ISR** (10 Hz) reads the DMA write position, classifies the latest
   range-channel sample, and updates the output GPIOs / PWM duty cycle.
4. The CPU sleeps with `WFI` between interrupts. An optional **deep-sleep**
   timer can drop the part into stop mode after an idle timeout, with an
   optional battery-voltage cutoff.
5. An optional **indicator LED** (`--indicator-pin`, PWM mode only) breathes a
   gamma-corrected heartbeat on the unused TIM1 channel — PA11/CH4, since the
   range output owns PB3/CH2. It serves as a "firmware alive" / finder light,
   and breathes faster as VCC drops past the warning/low thresholds (1S LiPo
   defaults: 2× at 3.5 V, 4× at 3.3 V; needs VREFINT/CH12 in the scan group).
   Before deep sleep — where TIM1 can't run — the pin is switched to a plain
   GPIO output held solid-on (~1 mA) so it stays usable as a finder while
   asleep, and is restored to PWM breathing on wake.

The boot image is a vector table + clock-init preamble + a copy stub that
relocates `.text` into SRAM and branches to it. See [`NB.md`](NB.md) for the
memory map, copy-stub details, and hard-won debugging notes.

## Repository layout

| Path | What it is |
|---|---|
| `adc_monitor_generator.py` | Code generator → emits `shellcode.c` / `.elf` / `.bin` and `shellcode_config.h` |
| `shellcode_template.c/.h` | C source the generator compiles |
| `shellcode.ld` | Linker script (RAM-resident image) |
| `pyrsp_py32f003.py` | Host-side PY32F003/F030 debugger class (Black Magic Probe / GDB-RSP) |
| `inject_and_run.py` | Inject + run a generated image via pyrsp |
| `query_state.py`, `read_adc_buffer.py`, `repl.py` | Legacy GDB/pyrsp host tools |
| `live-tools/` | Rust replacement for the host tools — native probe-rs, no GDB server |
| `py32f0xx.h` | PY32F0xx device header (third-party, see Credits) |
| `*.sh` | Probe-bring-up / flash convenience scripts |

## Requirements

- An SWD probe — a CMSIS-DAP / [Glasgow](https://glasgow-embedded.org/) probe,
  or a [Black Magic Probe](https://black-magic.org/).
- `arm-none-eabi-gcc` toolchain (to compile the generated shellcode).
- [`probe-rs`](https://probe.rs/) (for the live tools and reads).
- Python 3 with [`pyrsp`](https://github.com/stef/pyrsp) (for the legacy host tools).
- Rust toolchain (to build `live-tools/`).

## Quick start

Generate an image (PWM mode, ~8 h deep-sleep timeout) and write the artifacts
into the current directory:

```sh
python3 adc_monitor_generator.py --deep-sleep-timeout 8 --pwm-mode --save-output .
```

Generate a GPIO-bang build with custom pins and channels:

```sh
python3 adc_monitor_generator.py \
  --deep-sleep-timeout 8 \
  --output-high PA4 --output-mid PA5 --no-low-gpio --active-high \
  --adc-channels 7,3,6,12 --range-channel 7 \
  --save-output .
```

Run `python3 adc_monitor_generator.py --help` for the full option set
(channels, output pins, range thresholds, RAM address, sysclk, deep-sleep
battery cutoff, …).

### Flash + run

Start a probe-rs GDB server and inject the image (the legacy path):

```sh
probe-rs gdb --protocol swd --speed 1000 --chip py32f030x8 \
  --gdb-connection-string 127.0.0.1:1337
python3 ../shellcode-bootloader/flash_and_run.py --init-clocks shellcode.elf --verify --reset-first
```

### Inspect live state (no halt)

The Rust `live-tools` attach directly via probe-rs (stop any GDB server first):

```sh
cd live-tools && cargo build --release
./target/release/adc-live query        # read state vars without halting
./target/release/adc-live read-buffer  # snapshot the ADC ring buffer
```

Or read RAM/peripherals straight from the CLI:

```sh
# adc_isr_count — should climb ~10/sec across two reads
probe-rs read --protocol swd --speed 1000 --chip py32f030x8 b32 0x200012c4 1
```

## License

BSD 3-Clause — see [`LICENSE`](LICENSE). Have fun, kids.

## Credits

`py32f0xx.h` is a third-party PY32F0xx device header (a merge of CMSIS
`core_cm0plus.h` and the Puya device header, with modifications by Stefan
Wagner) and carries its own licensing.
