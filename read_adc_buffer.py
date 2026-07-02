#!/usr/bin/env python3
"""
Read ADC ring buffer from running shellcode via SWD.

Halts the MCU, reads the ring buffer and state variables, then restarts
the shellcode from its entry point for a clean re-init. Sorts buffer
contents into per-channel vectors based on the known scan order.

Symbol addresses are read from the ELF file via arm-none-eabi-nm.
"""

import argparse
import struct
import subprocess
import sys
from pathlib import Path

from py32tools.pyrsp_py32f003 import PY32F003

# Default scan channels in ascending order (must match what was compiled)
DEFAULT_CHANNELS = [2, 8, 9, 12]

CHANNEL_NAMES = {
    0: 'PA0', 1: 'PA1', 2: 'PA2', 3: 'PA3',
    4: 'PA4', 5: 'PA5', 6: 'PA6', 7: 'PA7',
    8: 'PB0', 9: 'PB1',
    11: 'TEMPSNS',
    12: 'VREFINT',
}

ADC_BUFFER_SIZE = 128


def get_symbols(elf_path):
    """Extract symbol addresses from ELF via nm."""
    result = subprocess.run(
        ['arm-none-eabi-nm', '-n', str(elf_path)],
        capture_output=True, text=True, check=True
    )
    symbols = {}
    for line in result.stdout.strip().split('\n'):
        parts = line.split()
        if len(parts) == 3:
            addr, _typ, name = parts
            symbols[name] = int(addr, 16)
    return symbols


def restart_shellcode(mcu, entry_addr):
    """Set PC to shellcode entry point and resume execution.

    Uses the same G-packet approach as inject_and_run_shellcode to
    reliably set PC with Thumb bit before resuming.
    """
    pc_thumb = entry_addr | 0x01

    # Read all registers
    all_regs = mcu.rsp.fetch(b'g')
    decoded_hex = all_regs.decode('ascii')
    reg_bytes = bytearray(bytes.fromhex(decoded_hex))

    # Set PC (register 15, offset 60) and SP (register 13, offset 52)
    reg_bytes[60:64] = pc_thumb.to_bytes(4, byteorder='little')
    sp = 0x20001800
    reg_bytes[52:56] = sp.to_bytes(4, byteorder='little')

    # Write back all registers
    reg_hex = reg_bytes.hex().encode('ascii')
    mcu.rsp.fetchOK(b'G' + reg_hex)

    # Resume - use raw RSP send since mcu.resume() may try to read response
    mcu.rsp.send(b'c')


def read_snapshot(mcu, symbols):
    """
    Halt MCU, read all ADC state, then restart shellcode from entry point.

    Restarting from scratch avoids all the ADC desync issues that come from
    trying to pause/resume mid-conversion.
    """
    mcu.halt()

    snap = {}
    snap['buffer_index'] = mcu.read_u16(symbols['adc_buffer_index'])
    snap['last_value'] = mcu.read_u16(symbols['adc_last_value'])
    snap['isr_count'] = mcu.read_u32(symbols['adc_isr_count'])
    snap['range_state'] = mcu.read_u8(symbols['adc_range_state'])

    # Read entire ring buffer (128 x u16 = 256 bytes)
    buf_addr = symbols['adc_buffer']
    raw = mcu.dump_memory(buf_addr, ADC_BUFFER_SIZE * 2)
    snap['buffer'] = list(struct.unpack(f'<{ADC_BUFFER_SIZE}H', raw))

    # Restart shellcode from entry point (re-inits everything cleanly)
    restart_shellcode(mcu, symbols['shellcode_entry'])
    return snap


def sort_into_channels(buffer, buffer_index, channels):
    """
    Sort ring buffer into per-channel vectors.

    The DMA writes channels in a fixed ascending-scan order starting at buffer
    index 0: ch[0], ch[1], ..., ch[N-1], ch[0], ...  So channel i ALWAYS lives
    at absolute buffer positions where (pos % n_ch) == i, regardless of where
    the write cursor currently is. buffer_index is where the next DMA write will
    go (a 10Hz ISR snapshot), and is generally NOT on a group boundary.

    Earlier versions anchored the de-interleave directly to buffer_index without
    aligning to a scan-group boundary; whenever buffer_index %% n_ch != 0 (almost
    always) that rotated every channel into the wrong slot -- e.g. VREFINT
    showing another channel's value or a full-scale reading. We instead align to
    the channel phase fixed by the buffer (pos %% n_ch) and only walk groups that
    are safely behind the cursor.

    Returns dict of {channel_num: [values]} with oldest first.
    """
    n_ch = len(channels)
    n_samples = len(buffer)
    result = {ch: [] for ch in channels}
    if n_ch == 0:
        return result

    # The cursor's group boundary: the start of the group DMA is currently
    # writing. Anything at or after this (up to the cursor) is a partial/in-
    # flight group, so the last *complete* group ends here.
    cursor_group_start = (buffer_index - (buffer_index % n_ch)) % n_samples

    # Number of whole groups that fit while leaving the in-flight group out.
    n_groups = (n_samples // n_ch) - 1

    # Oldest complete group, walking forward from there. Aligned to the fixed
    # channel phase (each group begins at a multiple of n_ch within the buffer).
    start = (cursor_group_start - n_groups * n_ch) % n_samples

    for group in range(n_groups):
        base = (start + group * n_ch) % n_samples
        for i, ch in enumerate(channels):
            result[ch].append(buffer[(base + i) % n_samples])

    return result


def main():
    parser = argparse.ArgumentParser(
        description="Read ADC ring buffer from PY32F030 via SWD"
    )
    parser.add_argument('-e', '--elf', default='build/shellcode.elf',
                        help='ELF file for symbol addresses (default: build/shellcode.elf)')
    parser.add_argument('-d', '--device', default='127.0.0.1:1337',
                        help='GDB device (default: 127.0.0.1:1337)')
    parser.add_argument('-c', '--channels', default=None,
                        help='Comma-separated channel list (default: 2,8,9,11)')
    parser.add_argument('-n', '--num-samples', type=int, default=8,
                        help='Number of recent samples per channel to show (default: 8)')
    parser.add_argument('--raw', action='store_true',
                        help='Also dump raw ring buffer')
    args = parser.parse_args()

    channels = DEFAULT_CHANNELS
    if args.channels:
        channels = [int(x.strip()) for x in args.channels.split(',')]

    elf_path = Path(args.elf)
    if not elf_path.exists():
        print(f"Error: ELF file not found: {elf_path}")
        return 1

    symbols = get_symbols(elf_path)

    required = ['adc_buffer', 'adc_buffer_index',
                'adc_last_value', 'adc_isr_count', 'adc_range_state']
    missing = [s for s in required if s not in symbols]
    if missing:
        print(f"Error: missing symbols in ELF: {missing}")
        return 1

    print(f"Connecting to {args.device}...")
    try:
        with PY32F003(verbose=False, device=args.device) as mcu:
            snap = read_snapshot(mcu, symbols)
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        return 1

    # Print state
    range_names = {0: 'NONE', 1: 'LOW', 2: 'MID', 3: 'HIGH'}
    print()
    print("=== ADC State ===")
    print(f"  buffer_index:   {snap['buffer_index']}")
    print(f"  last_value:     {snap['last_value']} (0x{snap['last_value']:03X})")
    print(f"  isr_count:      {snap['isr_count']}")
    print(f"  range_state:    {snap['range_state']} ({range_names.get(snap['range_state'], '?')})")
    print()

    # Sort into channels
    per_channel = sort_into_channels(snap['buffer'], snap['buffer_index'], channels)

    n_show = min(args.num_samples, len(per_channel[channels[0]]))

    print(f"=== Per-Channel (last {n_show} samples) ===")
    for ch in channels:
        name = CHANNEL_NAMES.get(ch, f'CH{ch}')
        vals = per_channel[ch][-n_show:]
        vals_str = ', '.join(f'{v:4d}' for v in vals)
        if vals:
            avg = sum(vals) / len(vals)
            print(f"  CH{ch:2d} ({name:7s}): [{vals_str}]  avg={avg:.0f}")
        else:
            print(f"  CH{ch:2d} ({name:7s}): (no data)")

    # Derive VCC from VREFINT if present
    if 12 in per_channel and per_channel[12]:
        vrefint_avg = sum(per_channel[12][-n_show:]) / n_show
        if vrefint_avg > 0:
            # VREFINT is nominally 1.2V. ADC reads it with VCC as reference.
            # vrefint_raw = 1.2V / VCC * 4095
            # => VCC = 1.2V * 4095 / vrefint_raw
            vcc = 1.2 * 4095.0 / vrefint_avg
            print(f"\n  Derived VCC:    {vcc:.3f}V  (from VREFINT avg={vrefint_avg:.0f})")

    if args.raw:
        print(f"\n=== Raw Ring Buffer ({ADC_BUFFER_SIZE} samples) ===")
        buf = snap['buffer']
        for row in range(0, ADC_BUFFER_SIZE, 16):
            vals = buf[row:row+16]
            hex_str = ' '.join(f'{v:04X}' for v in vals)
            marker = ' <-- idx' if row <= snap['buffer_index'] < row + 16 else ''
            print(f"  [{row:3d}] {hex_str}{marker}")

    print()
    return 0


if __name__ == '__main__':
    sys.exit(main())
