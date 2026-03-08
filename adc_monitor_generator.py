#!/usr/bin/env python3
"""
ADC Monitor Code Generator for PY32F030

Generates ARM Thumb shellcode that:
1. Initializes ADC on a configurable channel (continuous or single-shot)
2. Sets up a timer interrupt every 100ms
3. In the interrupt handler, reads the ADC value and compares it to
   configurable voltage ranges
4. Sets HIGH_RANGE, MID_RANGE, or LOW_RANGE GPIO outputs based on which
   range the ADC value falls into
5. Sleeps CPU with WFI between interrupts for power efficiency

Default ranges (12-bit ADC, 0-4095):
  HIGH: 3500-4095  (near VBUS / full scale)
  MID:  350-500    (1:10 divider range)
  LOW:  0-100      (near ground, optional GPIO)

Usage:
    from adc_monitor_generator import generate_adc_monitor_shellcode, inject_and_run

    shellcode = generate_adc_monitor_shellcode()

    from pyrsp_py32f003 import PY32F003
    with PY32F003() as mcu:
        inject_and_run(mcu, shellcode)
"""

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Optional, Tuple

# Import PY32F003 class for hardware constants and utilities
from pyrsp_py32f003 import PY32F003

# =============================================================================
# Hardware Definitions
# =============================================================================

DEFAULT_SYSCLK_HZ = PY32F003.DEFAULT_SYSCLK_HZ

GPIO_BASES = {
    'A': PY32F003.GPIOA_BASE,
    'B': PY32F003.GPIOB_BASE,
    'F': PY32F003.GPIOF_BASE,
}

# ADC channel to GPIO pin mapping for PY32F030
# Only external channels that map to GPIO pins
ADC_CHANNEL_MAP = {
    0: ('A', 0),
    1: ('A', 1),
    2: ('A', 2),
    3: ('A', 3),
    4: ('A', 4),
    5: ('A', 5),
    6: ('A', 6),
    7: ('A', 7),
    8: ('B', 0),
    9: ('B', 1),
    # 10: reserved
    # 11: temp sensor (internal)
    # 12: VREFINT (internal)
}


def parse_pin_spec(spec: str) -> Tuple[str, int]:
    """Parse a pin specification like 'PA7', 'PB3', or bare pin number '7' (defaults to port A)."""
    spec = spec.strip()
    try:
        return ('A', int(spec))
    except ValueError:
        pass
    port, pin = PY32F003.parse_gpio_pin(spec)
    return (port, pin)


# =============================================================================
# C Code Generator
# =============================================================================

def generate_c_code(adc_channel: int, adc_port: str, adc_pin: int,
                    output_high_port: str, output_high_pin: int, output_high_active: int,
                    output_mid_port: str, output_mid_pin: int, output_mid_active: int,
                    output_low_port: Optional[str], output_low_pin: Optional[int],
                    output_low_active: int,
                    high_range: Tuple[int, int],
                    mid_range: Tuple[int, int],
                    low_range: Tuple[int, int],
                    adc_continuous: bool,
                    sysclk_hz: int) -> str:
    """Generate C code for ADC monitor shellcode from template."""

    template_path = Path(__file__).parent / "shellcode_template.c"
    with open(template_path, 'r') as f:
        template = f.read()

    has_low = output_low_port is not None

    replacements = {
        '{{ADC_CHANNEL}}': str(adc_channel),
        '{{ADC_GPIO_BASE}}': f'0x{GPIO_BASES[adc_port]:08X}U',
        '{{ADC_GPIO_PIN}}': str(adc_pin),
        '{{ADC_GPIO_PORT_IDX}}': str(ord(adc_port) - ord('A')),
        '{{ADC_CONTINUOUS}}': '1' if adc_continuous else '0',

        '{{OUTPUT_HIGH_GPIO_BASE}}': f'0x{GPIO_BASES[output_high_port]:08X}U',
        '{{OUTPUT_HIGH_PIN}}': str(output_high_pin),
        '{{OUTPUT_HIGH_CLOCK_BIT}}': str(ord(output_high_port) - ord('A')),
        '{{OUTPUT_HIGH_ACTIVE}}': str(output_high_active),

        '{{OUTPUT_MID_GPIO_BASE}}': f'0x{GPIO_BASES[output_mid_port]:08X}U',
        '{{OUTPUT_MID_PIN}}': str(output_mid_pin),
        '{{OUTPUT_MID_CLOCK_BIT}}': str(ord(output_mid_port) - ord('A')),
        '{{OUTPUT_MID_ACTIVE}}': str(output_mid_active),

        '{{HAS_LOW_RANGE_GPIO}}': '1' if has_low else '0',
        '{{OUTPUT_LOW_GPIO_BASE}}': f'0x{GPIO_BASES[output_low_port]:08X}U' if has_low else '0x50000000U',
        '{{OUTPUT_LOW_PIN}}': str(output_low_pin) if has_low else '0',
        '{{OUTPUT_LOW_CLOCK_BIT}}': str(ord(output_low_port) - ord('A')) if has_low else '0',
        '{{OUTPUT_LOW_ACTIVE}}': str(output_low_active),

        '{{HIGH_RANGE_MIN}}': str(high_range[0]),
        '{{HIGH_RANGE_MAX}}': str(high_range[1]),
        '{{MID_RANGE_MIN}}': str(mid_range[0]),
        '{{MID_RANGE_MAX}}': str(mid_range[1]),
        '{{LOW_RANGE_MIN}}': str(low_range[0]),
        '{{LOW_RANGE_MAX}}': str(low_range[1]),

        '{{SYSCLK_HZ}}': str(sysclk_hz),
    }

    c_code = template
    for placeholder, value in replacements.items():
        c_code = c_code.replace(placeholder, value)

    return c_code


# =============================================================================
# Linker Script Generator
# =============================================================================

def generate_linker_script(ram_address: int = 0x20000A00) -> str:
    return f"""
/* Linker script for ADC monitor shellcode */

MEMORY
{{
    RAM (rwx) : ORIGIN = 0x{ram_address:08X}, LENGTH = 2K
}}

SECTIONS
{{
    .text : {{
        *(.text.entry)
        *(.text*)
        *(.rodata*)
    }} > RAM

    .data : {{
        *(.data*)
    }} > RAM

    .bss : {{
        *(.bss*)
        *(COMMON)
    }} > RAM

    /DISCARD/ : {{
        *(.ARM.exidx*)
        *(.ARM.extab*)
    }}
}}

ENTRY(shellcode_entry)
"""


# =============================================================================
# Compiler Invocation
# =============================================================================

def compile_shellcode(c_code: str, linker_script: str,
                      output_path: Optional[Path] = None) -> bytes:
    """Compile C code to ARM Thumb binary shellcode."""

    try:
        subprocess.run(['arm-none-eabi-gcc', '--version'],
                       capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        raise RuntimeError(
            "arm-none-eabi-gcc not found. Please install ARM GCC toolchain:\n"
            "  macOS: brew install arm-none-eabi-gcc\n"
            "  Linux: sudo apt-get install gcc-arm-none-eabi"
        )

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)

        c_file = tmpdir_path / "shellcode.c"
        h_file = tmpdir_path / "shellcode_template.h"
        ld_file = tmpdir_path / "shellcode.ld"
        elf_file = tmpdir_path / "shellcode.elf"
        bin_file = tmpdir_path / "shellcode.bin"

        c_file.write_text(c_code)
        ld_file.write_text(linker_script)

        # Copy header file
        header_src = Path(__file__).parent / "shellcode_template.h"
        import shutil
        shutil.copy(header_src, h_file)

        compile_cmd = [
            'arm-none-eabi-gcc',
            '-mcpu=cortex-m0plus',
            '-mthumb',
            '-O2',
            '-ffunction-sections',
            '-fdata-sections',
            '-nostdlib',
            '-nostartfiles',
            '-T', str(ld_file),
            str(c_file),
            '-o', str(elf_file)
        ]

        print("Compiling shellcode...")
        print(f"  Command: {' '.join(compile_cmd)}")

        result = subprocess.run(compile_cmd, capture_output=True, text=True)
        if result.returncode != 0:
            print("Compilation failed!")
            print("STDOUT:", result.stdout)
            print("STDERR:", result.stderr)
            raise RuntimeError(f"Compilation failed: {result.stderr}")

        print("  Compilation successful")

        objcopy_cmd = [
            'arm-none-eabi-objcopy',
            '-O', 'binary',
            str(elf_file),
            str(bin_file)
        ]

        print("Extracting binary...")
        result = subprocess.run(objcopy_cmd, capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(f"objcopy failed: {result.stderr}")

        print("  Binary extracted")

        shellcode = bin_file.read_bytes()
        print(f"  Shellcode size: {len(shellcode)} bytes")

        if output_path:
            output_path = Path(output_path)
            output_path.mkdir(parents=True, exist_ok=True)

            import shutil
            shutil.copy(elf_file, output_path / "shellcode.elf")
            shutil.copy(bin_file, output_path / "shellcode.bin")
            shutil.copy(h_file, output_path / "shellcode_template.h")
            (output_path / "shellcode.c").write_text(c_code)
            (output_path / "shellcode.ld").write_text(linker_script)

            print(f"  Saved to: {output_path}")

        return shellcode


# =============================================================================
# Main Generator Function
# =============================================================================

def generate_adc_monitor_shellcode(adc_channel: int = 2,
                                    output_high_pin: str = "PA11",
                                    output_mid_pin: str = "PB3",
                                    output_low_pin: Optional[str] = "PA15",
                                    high_range: Tuple[int, int] = (3500, 4095),
                                    mid_range: Tuple[int, int] = (350, 500),
                                    low_range: Tuple[int, int] = (0, 100),
                                    output_high_active: int = 0,
                                    output_mid_active: int = 0,
                                    output_low_active: int = 0,
                                    adc_continuous: bool = True,
                                    ram_address: int = 0x20000A00,
                                    sysclk_hz: int = DEFAULT_SYSCLK_HZ,
                                    save_output: Optional[str] = None) -> bytes:
    """
    Generate ADC monitor shellcode.

    Args:
        adc_channel: ADC channel number (0-9 for external, 11=temp, 12=vref)
        output_high_pin: GPIO for HIGH_RANGE indicator (e.g., "PA11")
        output_mid_pin: GPIO for MID_RANGE indicator (e.g., "PB3")
        output_low_pin: GPIO for LOW_RANGE indicator (e.g., "PA15"), None to disable
        high_range: (min, max) ADC values for HIGH range
        mid_range: (min, max) ADC values for MID range
        low_range: (min, max) ADC values for LOW range
        output_high_active: 1 = active high, 0 = active low for HIGH_RANGE pin
        output_mid_active: 1 = active high, 0 = active low for MID_RANGE pin
        output_low_active: 1 = active high, 0 = active low for LOW_RANGE pin
        adc_continuous: True for continuous ADC, False for single-shot on timer
        ram_address: Target RAM address
        sysclk_hz: System clock in Hz
        save_output: Optional directory to save build artifacts

    Returns:
        Shellcode as bytes
    """

    # Resolve ADC channel to GPIO pin
    if adc_channel in ADC_CHANNEL_MAP:
        adc_port, adc_pin = ADC_CHANNEL_MAP[adc_channel]
    else:
        raise ValueError(f"ADC channel {adc_channel} is not an external channel (0-9)")

    # Parse output pin specs
    oh_port, oh_pin = parse_pin_spec(output_high_pin)
    om_port, om_pin = parse_pin_spec(output_mid_pin)

    ol_port = ol_pin = None
    if output_low_pin is not None:
        ol_port, ol_pin = parse_pin_spec(output_low_pin)

    adc_pin_name = f"P{adc_port}{adc_pin}"
    oh_name = f"P{oh_port}{oh_pin}"
    om_name = f"P{om_port}{om_pin}"
    ol_name = f"P{ol_port}{ol_pin}" if ol_port else "None"

    print("\n" + "=" * 70)
    print("ADC Monitor Shellcode Generator")
    print("=" * 70)
    print()
    print(f"Configuration:")
    print(f"  ADC channel: {adc_channel} ({adc_pin_name})")
    print(f"  ADC mode: {'continuous' if adc_continuous else 'single-shot (timer-triggered)'}")
    print(f"  HIGH_RANGE output: {oh_name} (active {'high' if output_high_active else 'low'})")
    print(f"  MID_RANGE output:  {om_name} (active {'high' if output_mid_active else 'low'})")
    print(f"  LOW_RANGE output:  {ol_name}{' (active ' + ('high' if output_low_active else 'low') + ')' if ol_port else ''}")
    print(f"  Sampling rate: 10 Hz (100ms timer)")
    print(f"  RAM address: 0x{ram_address:08X}")
    print(f"  System clock: {sysclk_hz / 1e6:.1f} MHz")
    print()
    print(f"Ranges (12-bit ADC, 0-4095):")
    print(f"  HIGH: {high_range[0]}-{high_range[1]}")
    print(f"  MID:  {mid_range[0]}-{mid_range[1]}")
    print(f"  LOW:  {low_range[0]}-{low_range[1]}")
    print()

    # Generate C code
    print("Generating C code...")
    c_code = generate_c_code(
        adc_channel, adc_port, adc_pin,
        oh_port, oh_pin, output_high_active,
        om_port, om_pin, output_mid_active,
        ol_port, ol_pin, output_low_active,
        high_range, mid_range, low_range,
        adc_continuous, sysclk_hz
    )
    print("  C code generated")
    print()

    # Generate linker script
    print("Generating linker script...")
    linker_script = generate_linker_script(ram_address)
    print("  Linker script generated")
    print()

    # Compile
    shellcode = compile_shellcode(c_code, linker_script, save_output)

    print()
    print("=" * 70)
    print("Shellcode Ready!")
    print("=" * 70)
    print()
    print(f"Size: {len(shellcode)} bytes")
    print(f"Target: 0x{ram_address:08X}")
    print()
    print("Detection Logic:")
    print(f"  ADC {high_range[0]}-{high_range[1]} -> {oh_name} active")
    print(f"  ADC {mid_range[0]}-{mid_range[1]} -> {om_name} active")
    if ol_port:
        print(f"  ADC {low_range[0]}-{low_range[1]} -> {ol_name} active")
    else:
        print(f"  ADC {low_range[0]}-{low_range[1]} -> (no GPIO)")
    print()

    return shellcode


# =============================================================================
# Injection
# =============================================================================

def inject_and_run(mcu, shellcode: bytes, ram_address: int = 0x20000A00):
    """Inject ADC monitor shellcode into RAM and execute."""
    mcu.inject_and_run_shellcode(shellcode, ram_address)


# =============================================================================
# Command Line Interface
# =============================================================================

def parse_range(s: str) -> Tuple[int, int]:
    """Parse a range string like '350-500' into (350, 500)."""
    parts = s.split('-')
    if len(parts) != 2:
        raise ValueError(f"Invalid range '{s}', expected format: MIN-MAX")
    return (int(parts[0]), int(parts[1]))


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Generate ADC monitor shellcode for PY32F030",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Default: ADC channel 2 (PA2), outputs on PA11/PB3/PA15
  python adc_monitor_generator.py

  # Custom ADC channel and output pins
  python adc_monitor_generator.py --adc-channel 7 --output-high PA4 --output-mid PA5

  # Custom ranges
  python adc_monitor_generator.py --high-range 3000-4095 --mid-range 200-800

  # No low-range GPIO output
  python adc_monitor_generator.py --no-low-gpio

  # Single-shot ADC mode (triggered by timer)
  python adc_monitor_generator.py --single-shot

  # Active-high outputs (default is active-low for PFET gates)
  python adc_monitor_generator.py --active-high

  # Save build artifacts
  python adc_monitor_generator.py --save-output ./build
        """
    )

    parser.add_argument('--adc-channel', type=int, default=2,
                        help='ADC channel number (0-9 external, default: 2 = PA2)')
    parser.add_argument('--output-high', type=str, default='PA11',
                        help='GPIO for HIGH_RANGE indicator (default: PA11)')
    parser.add_argument('--output-mid', type=str, default='PB3',
                        help='GPIO for MID_RANGE indicator (default: PB3)')
    parser.add_argument('--output-low', type=str, default='PA15',
                        help='GPIO for LOW_RANGE indicator (default: PA15)')
    parser.add_argument('--no-low-gpio', action='store_true',
                        help='Disable LOW_RANGE GPIO output')

    parser.add_argument('--high-range', type=str, default='3500-4095',
                        help='HIGH range as MIN-MAX (default: 3500-4095)')
    parser.add_argument('--mid-range', type=str, default='350-500',
                        help='MID range as MIN-MAX (default: 350-500)')
    parser.add_argument('--low-range', type=str, default='0-100',
                        help='LOW range as MIN-MAX (default: 0-100)')

    parser.add_argument('--active-high', action='store_true',
                        help='Outputs are active-high (default: active-low for PFET gates)')

    parser.add_argument('--single-shot', action='store_true',
                        help='Use single-shot ADC mode (default: continuous)')

    parser.add_argument('--ram-addr', type=lambda x: int(x, 0), default=0x20000A00,
                        help='Target RAM address (default: 0x20000A00)')
    parser.add_argument('--sysclk-mhz', type=float, default=24.0,
                        help='System clock in MHz (default: 24.0)')
    parser.add_argument('--save-output', type=str,
                        help='Directory to save build artifacts')
    parser.add_argument('--output-hex', action='store_true',
                        help='Print shellcode as hex')

    args = parser.parse_args()

    sysclk_hz = int(args.sysclk_mhz * 1e6)

    output_low = None if args.no_low_gpio else args.output_low

    shellcode = generate_adc_monitor_shellcode(
        adc_channel=args.adc_channel,
        output_high_pin=args.output_high,
        output_mid_pin=args.output_mid,
        output_low_pin=output_low,
        high_range=parse_range(args.high_range),
        mid_range=parse_range(args.mid_range),
        low_range=parse_range(args.low_range),
        output_high_active=1 if args.active_high else 0,
        output_mid_active=1 if args.active_high else 0,
        output_low_active=1 if args.active_high else 0,
        adc_continuous=not args.single_shot,
        ram_address=args.ram_addr,
        sysclk_hz=sysclk_hz,
        save_output=args.save_output,
    )

    if args.output_hex:
        print("Shellcode (hex):")
        print(shellcode.hex())
        print()


if __name__ == '__main__':
    main()
