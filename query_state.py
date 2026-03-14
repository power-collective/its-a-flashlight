#!/usr/bin/env python3
"""Quick query of ADC monitor state variables via SWD (non-destructive, no halt)."""

import struct
import subprocess
import sys
from pathlib import Path

from pyrsp_py32f003 import PY32F003


def get_symbols(elf_path):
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


def main():
    elf = sys.argv[1] if len(sys.argv) > 1 else 'shellcode.elf'
    device = sys.argv[2] if len(sys.argv) > 2 else '/dev/cu.usbmodem101'

    symbols = get_symbols(elf)

    with PY32F003(verbose=False, device=device) as mcu:

        def read_u8(name):
            if name in symbols:
                return struct.unpack('B', mcu.dump_memory(symbols[name], 1))[0]
            return None

        def read_u16(name):
            if name in symbols:
                return struct.unpack('<H', mcu.dump_memory(symbols[name], 2))[0]
            return None

        def read_u32(name):
            if name in symbols:
                return struct.unpack('<I', mcu.dump_memory(symbols[name], 4))[0]
            return None

        isr_count = read_u32('adc_isr_count')
        write_count = read_u32('adc_write_count')
        last_value = read_u16('adc_last_value')
        range_state = read_u8('adc_range_state')
        sleep_req = read_u8('sleep_requested')
        sleep_st = read_u8('sleep_state')
        sleep_chk = read_u32('sleep_check_count')
        sleep_ent = read_u32('sleep_enter_count')

        range_names = {0: 'NONE', 1: 'LOW', 2: 'MID', 3: 'HIGH'}

        print(f"adc_isr_count:    {isr_count}  ({isr_count/10:.1f}s uptime)" if isr_count is not None else "adc_isr_count:    (not found)")
        print(f"adc_write_count:  {write_count}" if write_count is not None else "adc_write_count:  (not found)")
        print(f"adc_last_value:   {last_value} (0x{last_value:03X})" if last_value is not None else "adc_last_value:   (not found)")
        print(f"adc_range_state:  {range_state} ({range_names.get(range_state, '?')})" if range_state is not None else "adc_range_state:  (not found)")
        print(f"sleep_requested:  {sleep_req}" if sleep_req is not None else "sleep_requested:  (not found)")
        print(f"sleep_state:      {sleep_st}" if sleep_st is not None else "sleep_state:      (not found)")
        print(f"sleep_check_count: {sleep_chk}" if sleep_chk is not None else "sleep_check_count: (not found)")
        print(f"sleep_enter_count: {sleep_ent}" if sleep_ent is not None else "sleep_enter_count: (not found)")



if __name__ == '__main__':
    main()
