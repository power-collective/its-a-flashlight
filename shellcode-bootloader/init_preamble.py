#!/usr/bin/env python3
"""
init_preamble.py - PY32F030 clock/peripheral init preamble as Thumb shellcode.

The "inject and run" path (pyrsp inject_and_run_shellcode) resets the MCU first,
so the *original flashed application's* SystemInit runs and leaves clocks + GPIO/
ADC/timer/RTC peripheral clocks enabled. The injected shellcode inherits that
state and never sets up clocks itself.

A persistently flashed shellcode (flash_and_run.py) boots from a cold reset into
nothing: HSI at the 8 MHz power-on default, no peripheral clocks. So the same
shellcode that works injected is dead when flashed.

This module emits a small position-independent Thumb-1 routine that reproduces
what SystemInit would have done:

  1. HSI -> 24 MHz using factory trim (RCC_ICSCR), wait for HSIRDY
  2. FLASH_ACR latency = 0 (0 wait states is valid up to 24 MHz)
  3. RCC_IOPENR  : GPIOA, GPIOB, GPIOF clock enable
  4. RCC_APBENR1 : TIM3, RTCAPB, PWR
  5. RCC_APBENR2 : TIM1, TIM14, TIM16, TIM17, ADC

It is fully self-contained (its own literal pool, no relocations) and can run at
any address. Prepend it to a payload, or inject it standalone before injecting an
app that assumes an initialized machine.

Register values are taken directly from pyrsp_py32f003.py
(configure_hsi_24mhz / enable_gpio_clocks / enable_adc_clock) and py32f0xx.h.
"""

import struct

# ---------------------------------------------------------------------------
# Register addresses (PY32F030)
# ---------------------------------------------------------------------------
RCC_CR              = 0x40021000   # poll bit 10 (HSIRDY)
RCC_ICSCR           = 0x40021004
RCC_IOPENR          = 0x40021034
RCC_APBENR1         = 0x4002103C
RCC_APBENR2         = 0x40021040
FLASH_ACR           = 0x40022000
HSI_TRIM_24MHZ_ADDR = 0x1FFF0F10   # factory 24 MHz trim word

# ICSCR field encodings
ICSCR_HSI_FS_MASK   = 0x0000E000
ICSCR_HSI_FS_24MHZ  = 0x00008000
ICSCR_HSI_TRIM_MASK = 0x00001FFF

RCC_CR_HSIRDY       = (1 << 10)

# IOPENR: GPIOA(0) | GPIOB(1) | GPIOF(5)
IOPENR_BITS  = (1 << 0) | (1 << 1) | (1 << 5)

# APBENR1: TIM3(1) | RTCAPB(10) | PWR(28)
APBENR1_BITS = (1 << 1) | (1 << 10) | (1 << 28)

# APBENR2: TIM1(11) | TIM14(15) | TIM16(17) | TIM17(18) | ADC(20)
APBENR2_BITS = (1 << 11) | (1 << 15) | (1 << 17) | (1 << 18) | (1 << 20)


def _ldr_pc(rt, pc_after, literal_off):
    """Encode Thumb-1 'ldr Rt, [PC, #imm]'.  pc_after = addr of instr + 4."""
    base = pc_after & ~3
    imm = literal_off - base
    assert 0 <= imm < 1024 and imm % 4 == 0, f"ldr imm out of range: {imm}"
    return struct.pack('<H', 0x4800 | (rt << 8) | (imm // 4))


def build_preamble() -> bytes:
    """
    Build the clock/peripheral init preamble.

    Strategy: keep the hand-assembled code tiny by doing absolute writes from a
    literal pool. We use a fixed instruction layout so PC-relative loads resolve
    against a literal pool placed immediately after the code.

    To stay simple and robust we generate the code in two passes: first emit the
    instruction stream with placeholder literal offsets, then knowing the code
    length, append the literal pool and back-patch the ldr offsets.

    Register usage:
      r0 = scratch / address
      r1 = scratch / value
      r2 = scratch (read-modify-write temp)
    """
    # Literal pool laid out after the code. We reference each literal by index;
    # actual byte offset is resolved once code length is known.
    literals = []

    def lit(value):
        """Intern a 32-bit literal, return its index."""
        if value in literals:
            return literals.index(value)
        literals.append(value)
        return len(literals) - 1

    # Pre-intern literals in a stable order.
    L_ICSCR        = lit(RCC_ICSCR)
    L_TRIM_ADDR    = lit(HSI_TRIM_24MHZ_ADDR)
    L_FS_MASK_INV  = lit((~ICSCR_HSI_FS_MASK) & 0xFFFFFFFF)
    L_FS_24        = lit(ICSCR_HSI_FS_24MHZ)
    L_TRIM_MASK    = lit(ICSCR_HSI_TRIM_MASK)
    L_CR           = lit(RCC_CR)
    L_HSIRDY       = lit(RCC_CR_HSIRDY)
    L_FLASH_ACR    = lit(FLASH_ACR)
    L_IOPENR       = lit(RCC_IOPENR)
    L_IOPENR_BITS  = lit(IOPENR_BITS)
    L_APBENR1      = lit(RCC_APBENR1)
    L_APBENR1_BITS = lit(APBENR1_BITS)
    L_APBENR2      = lit(RCC_APBENR2)
    L_APBENR2_BITS = lit(APBENR2_BITS)

    # We emit instructions as (callable) thunks so we can resolve PC-relative
    # literal addresses after we know the total code size.
    code = bytearray()
    fixups = []  # (byte_offset_in_code, rt, literal_index)

    def emit(halfword):
        code.extend(struct.pack('<H', halfword))

    def emit_ldr(rt, lit_index):
        """Emit ldr Rt,[pc,#?] now; patch the offset later."""
        fixups.append((len(code), rt, lit_index))
        emit(0x4800 | (rt << 8))  # imm filled in during back-patch

    # --- HSI -> 24 MHz ---
    # r2 = *ICSCR
    emit_ldr(0, L_ICSCR)            # r0 = &ICSCR
    emit(0x6802)                   # ldr r2,[r0,#0]   r2 = ICSCR
    # r2 &= ~FS_MASK
    emit_ldr(1, L_FS_MASK_INV)     # r1 = ~FS_MASK
    emit(0x400A)                   # ands r2,r1
    # r2 |= FS_24MHZ
    emit_ldr(1, L_FS_24)           # r1 = FS_24
    emit(0x4311)                   # orrs r1,r2  -> r1 = r2|FS_24
    emit(0x000A)                   # movs r2,r1  (mov via lsl#0) keep in r2
    # clear trim bits: r2 &= ~TRIM_MASK
    emit_ldr(1, L_TRIM_MASK)       # r1 = TRIM_MASK
    emit(0x438A)                   # bics r2,r1
    # load factory trim, mask, OR in
    emit_ldr(1, L_TRIM_ADDR)       # r1 = &trim
    emit(0x6809)                   # ldr r1,[r1,#0]  r1 = trim word
    emit_ldr(0, L_TRIM_MASK)       # r0 = TRIM_MASK   (reuse r0 as scratch)
    emit(0x4001)                   # ands r1,r0      r1 = trim & TRIM_MASK
    emit(0x4311)                   # orrs r1,r2      r1 = r2 | trim
    # store back to ICSCR
    emit_ldr(0, L_ICSCR)           # r0 = &ICSCR
    emit(0x6001)                   # str r1,[r0,#0]

    # --- wait for HSIRDY ---
    emit_ldr(0, L_CR)              # r0 = &RCC_CR
    emit_ldr(2, L_HSIRDY)          # r2 = HSIRDY mask
    wait_target = len(code)
    emit(0x6801)                   # ldr r1,[r0,#0]
    emit(0x4211)                   # tst r1,r2
    # beq wait_target  (branch back if not ready)
    rel = (wait_target - (len(code) + 4)) >> 1
    emit(0xD000 | (rel & 0xFF))    # beq <wait_target>

    # --- FLASH_ACR latency = 0 ---
    emit_ldr(0, L_FLASH_ACR)       # r0 = &FLASH_ACR
    emit(0x2100)                   # movs r1,#0
    emit(0x6001)                   # str r1,[r0,#0]

    # --- helper pattern: *reg |= bits  (read-modify-write) ---
    def emit_set_bits(L_addr, L_bits):
        emit_ldr(0, L_addr)        # r0 = &reg
        emit(0x6801)               # ldr r1,[r0,#0]
        emit_ldr(2, L_bits)        # r2 = bits
        emit(0x4311)               # orrs r1,r2
        emit(0x6001)               # str r1,[r0,#0]

    emit_set_bits(L_IOPENR,  L_IOPENR_BITS)
    emit_set_bits(L_APBENR1, L_APBENR1_BITS)
    emit_set_bits(L_APBENR2, L_APBENR2_BITS)

    # Branch over the literal pool to the end of the blob. Whatever follows the
    # preamble (the copy stub when flashed, or the payload when prepended) is
    # placed immediately after, so falling through here must land there — NOT
    # in the literal pool, which is data and would execute as garbage.
    # Encoded after we know the pool size; emit a placeholder now.
    branch_off = len(code)
    emit(0xE000)                   # b <end>  (offset patched below)

    # Align code to 4 bytes so the literal pool is word-aligned.
    if len(code) % 4:
        emit(0xBF00)               # nop

    pool_base = len(code)

    # Back-patch all ldr offsets now that pool_base is known.
    for instr_off, rt, lit_index in fixups:
        lit_off = pool_base + lit_index * 4
        pc_after = instr_off + 4
        base = pc_after & ~3
        imm = lit_off - base
        assert 0 <= imm < 1024 and imm % 4 == 0, (
            f"literal out of ldr range (imm={imm}); pool too far from code")
        struct.pack_into('<H', code, instr_off,
                         0x4800 | (rt << 8) | (imm // 4))

    # Append literal pool.
    pool = bytearray()
    for value in literals:
        pool += struct.pack('<I', value & 0xFFFFFFFF)

    # Patch the "branch over pool" target now that the total size is known.
    # Target = end of blob (first byte after the pool).
    end_off = pool_base + len(pool)
    imm11 = (end_off - (branch_off + 4)) >> 1
    assert 0 <= imm11 < 0x400, f"branch-over-pool out of range: {imm11}"
    struct.pack_into('<H', code, branch_off, 0xE000 | (imm11 & 0x7FF))

    return bytes(code + pool)


# Number of bytes of code+pool, computed once.
PREAMBLE = build_preamble()
PREAMBLE_SIZE = len(PREAMBLE)


def prepend_preamble(shellcode: bytes) -> bytes:
    """
    Return preamble + shellcode, ready to inject as a single blob.

    The preamble runs first and falls through into the shellcode, so inject at
    the blob's start address and the shellcode sees an initialized machine
    (HSI 24MHz, GPIO/ADC/timer/RTC clocks) exactly as if the original app's
    SystemInit had run. The preamble is a multiple of 4 bytes, so the
    shellcode's alignment is preserved.
    """
    pre = build_preamble()
    assert len(pre) % 4 == 0
    return pre + shellcode


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(
        description="PY32F030 clock/peripheral init preamble shellcode")
    ap.add_argument('--bin', action='store_true',
                    help='Write raw preamble bytes to stdout')
    ap.add_argument('--prepend', metavar='SHELLCODE.bin',
                    help='Emit preamble + given shellcode to stdout (raw)')
    args = ap.parse_args()

    import sys
    if args.prepend:
        from pathlib import Path
        sys.stdout.buffer.write(prepend_preamble(Path(args.prepend).read_bytes()))
    elif args.bin:
        sys.stdout.buffer.write(build_preamble())
    else:
        blob = build_preamble()
        print(f"Preamble: {len(blob)} bytes")
        print(blob.hex())
