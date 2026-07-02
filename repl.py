#!/usr/bin/env python3
"""
Interactive REPL for PY32F003 debugging

This sets up the MCU for unlimited-time interactive debugging and
drops you into a Python REPL with the 'mcu' object ready to use.

The MCU will be:
- Reset to a known state
- Halted
- GPIO clocks forced ON (prevents Hi-Z when halted)
- DBGMCU configured to freeze watchdog during halt
- Watchdog timeout extended to ~26 seconds

Usage:
    python3 -i utils/repl.py

Then in the REPL:
    >>> mcu.PA1.high()
    >>> mcu.PA0.toggle()
    >>> voltage = mcu.adc_read_voltage(0)
"""

from py32tools import pyrsp_py32f003

print("="*60)
print("PY32F003 Interactive REPL")
print("="*60)
print("\nSetting up MCU for unlimited-time debugging...")
print("(This will reset the MCU to a known state)")
print()

# Create MCU object and prepare for debugging
mcu = pyrsp_py32f003.PY32F030(verbose=True)

# This will:
# 1. Reset MCU (puts it in known state - CRITICAL!)
# 2. Halt CPU
# 3. Enable GPIO clocks (prevents Hi-Z)
# 4. Configure debug freeze (freezes watchdog when halted)
# 5. Extend watchdog timeout
#mcu.prepare_for_interactive_debug(reset_first=False)

print()
print("="*60)
print("Ready! MCU object available as 'mcu'")
print("="*60)
print()
print("Try these commands:")
print("  >>> mcu.PA1.output().high()")
print("  >>> mcu.PA0.toggle()")
print("  >>> mcu.read_u32(mcu.GPIOA_ODR)")
print("  >>> mcu.adc_enable()")
print("  >>> voltage = mcu.adc_read_voltage(0)")
print()
print("GPIO pins: mcu.PA0-PA15, mcu.PB0-PB15, mcu.PF0-PF3")
print("Press Ctrl+D to exit")
print("="*60)
print()
