#!/usr/bin/env python3
"""pyrsp_py32f003 - Interactive debugger class for PY32F003/F030 MCUs.

Consolidates common operations for GPIO, Flash, and debugging via Black Magic Probe.
"""

import time
import threading
import glob as _glob
import re
import atexit
import weakref
from pyrsp.rsp import CortexM3, RSP

# Global registry of active connections for cleanup on interpreter exit
_active_connections = weakref.WeakSet()


# =============================================================================
# GDB Remote Serial Protocol RLE Decoding
# =============================================================================

def gdb_rle_decode(encoded):
    """Decode GDB Remote Serial Protocol RLE-encoded string.

    In GDB RSP:
    - '*' followed by a character indicates repetition
    - Repeat count = (ASCII value of char) - 28 total occurrences
    - The character before '*' is what gets repeated

    Args:
        encoded: RLE-encoded string

    Returns:
        str: Decoded string

    Example:
        >>> gdb_rle_decode('0* ')
        '000'  # '0' repeated (ASCII(space)=32, 32-29=3) times
        >>> gdb_rle_decode('00*!FF')
        '00000FF'  # '0' repeated (ASCII('!')=33, 33-29=4) times
    """
    decoded = []
    i = 0

    while i < len(encoded):
        if i + 1 < len(encoded) and encoded[i + 1] == "*":
            # We have a repeat sequence
            if i + 2 < len(encoded):
                # Get the character to repeat (before the *)
                char_to_repeat = encoded[i]
                # Get the repeat count character (after the *)
                repeat_char = encoded[i + 2]
                # Calculate total count: N - 28 (per GDB spec)
                total_count = ord(repeat_char) - 28

                decoded.append(char_to_repeat * total_count)
                i += 3  # Skip past the char, *, and count char
            else:
                # Malformed - just append what we have
                decoded.append(encoded[i])
                i += 1
        else:
            # Regular character
            decoded.append(encoded[i])
            i += 1

    return "".join(decoded)


def clean_and_decode_gdb_response(raw_input):
    """Clean up GDB response and decode RLE if needed.

    Handles packet markers like $ and # if present.
    Only performs RLE decoding if special characters are detected.

    Args:
        raw_input: Raw GDB response string

    Returns:
        str: Cleaned and decoded string (uppercase)

    Example:
        >>> clean_and_decode_gdb_response('$01000*!10#5a')
        '0100000000010'
    """
    # Remove any packet markers and checksums if present
    # GDB packets are typically $<data>#<checksum>
    cleaned = raw_input.strip()

    # If it starts with $, remove it
    cleaned = cleaned.removeprefix("$")

    # If there's a #checksum at the end, remove it
    if "#" in cleaned:
        cleaned = cleaned.split("#")[0]

    # Only decode RLE if '*' marker is present
    if "*" in cleaned:
        cleaned = gdb_rle_decode(cleaned)

    # Convert to uppercase to match expected output
    return cleaned.upper()


class Pin:
    """Represents a single GPIO pin with convenient methods

    This provides an elegant API for GPIO control:
        mcu.PA0.high()      # Set PA0 high
        mcu.PA0.low()       # Set PA0 low
        mcu.PA0.toggle()    # Toggle PA0
        value = mcu.PA0.read()  # Read PA0 physical state (from IDR)

    You can also use it as output or input:
        mcu.PA0.output()    # Configure as output
        mcu.PA0.input()     # Configure as input

    Pull resistor configuration:
        mcu.PA0.pull_up()   # Enable pull-up resistor
        mcu.PA0.pull_down() # Enable pull-down resistor
        mcu.PA0.pull_none() # Disable pull resistors (floating)

    Method chaining is supported:
        mcu.PA0.input().pull_up()  # Configure as input with pull-up

    Reading pin state:
        mcu.PA0.read()         # Read physical pin state (IDR) - works for both input/output
        mcu.PA0.read_input()   # Alias for read() - reads IDR
        mcu.PA0.read_output()  # Read output register (ODR) - what was written
    """

    def __init__(self, mcu, port, pin):
        """Initialize Pin object

        Args:
            mcu: PY32F003 instance
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)
        """
        self.mcu = mcu
        self.port = port
        self.pin = pin
        self.name = f"P{port}{pin}"

    def high(self):
        """Set pin HIGH"""
        self.mcu.gpio_set_high(self.port, self.pin)
        return self

    def low(self):
        """Set pin LOW"""
        self.mcu.gpio_set_low(self.port, self.pin)
        return self

    def toggle(self):
        """Toggle pin state

        Returns:
            int: New pin state (0 or 1)
        """
        return self.mcu.gpio_toggle(self.port, self.pin)

    def read(self):
        """Read pin state from IDR (Input Data Register)

        This reads the actual physical pin state, which works for both
        input and output pins. For input pins, it reads the external signal.
        For output pins, it reads back the driven state.

        Returns:
            int: Pin state (0 or 1)
        """
        return self.mcu.gpio_read_input(self.port, self.pin)

    def read_input(self):
        """Read pin input state (from IDR)

        Alias for read() - provided for API clarity.

        Returns:
            int: Pin state (0 or 1)
        """
        return self.mcu.gpio_read_input(self.port, self.pin)

    def read_output(self):
        """Read pin output state (from ODR)

        This reads what was written to the output register, not necessarily
        the actual pin state. Use read() or read_input() to read the physical
        pin state.

        Returns:
            int: Pin output register state (0 or 1)
        """
        return self.mcu.gpio_read_output(self.port, self.pin)

    def output(self):
        """Configure pin as output"""
        self.mcu.gpio_set_output(self.port, self.pin)
        return self

    def input(self):
        """Configure pin as input"""
        self.mcu.gpio_set_input(self.port, self.pin)
        return self

    def pull_up(self):
        """Enable pull-up resistor"""
        self.mcu.gpio_set_pull_up(self.port, self.pin)
        return self

    def pull_down(self):
        """Enable pull-down resistor"""
        self.mcu.gpio_set_pull_down(self.port, self.pin)
        return self

    def pull_none(self):
        """Disable pull resistors (floating)"""
        self.mcu.gpio_set_pull_none(self.port, self.pin)
        return self

    def __repr__(self):
        return f"Pin({self.name})"

    def __str__(self):
        return self.name


class PY32F003:
    """Interactive debugger for PY32F003/F030 MCUs via Black Magic Probe or TCP GDB

    Features:
    - Auto-detect device via glob pattern or connect via TCP
    - Context manager support (use with 'with' statement)
    - GPIO control (read/write pins, configure as input/output)
    - Flash operations (unlock, erase, program, read)
    - CPU control (halt, resume, reset)
    - Watchdog handling
    - Option byte management

    Example usage (Serial):
        with PY32F003() as mcu:
            mcu.halt()
            mcu.gpio_set_output('A', 1)
            mcu.gpio_set_high('A', 1)
            value = mcu.read_u32(mcu.GPIOA_ODR)
            print(f"GPIOA_ODR: 0x{value:04X}")

    Example usage (TCP):
        with PY32F003(device='localhost:2331') as mcu:
            mcu.halt()
            mcu.gpio_set_output('A', 1)
            mcu.gpio_set_high('A', 1)
    """

    # ========================================================================
    # Register Addresses - parsed from py32f0xx.h
    # ========================================================================

    # Flash memory
    FLASH_BASE = 0x08000000

    # SRAM
    SRAM_BASE = 0x20000000

    # GPIO bases
    GPIOA_BASE = 0x50000000
    GPIOB_BASE = 0x50000400
    GPIOF_BASE = 0x50001400

    # GPIO register offsets
    MODER_OFFSET = 0x00    # Mode register
    OTYPER_OFFSET = 0x04   # Output type register
    OSPEEDR_OFFSET = 0x08  # Output speed register
    PUPDR_OFFSET = 0x0C    # Pull-up/pull-down register
    IDR_OFFSET = 0x10      # Input data register
    ODR_OFFSET = 0x14      # Output data register
    BSRR_OFFSET = 0x18     # Bit set/reset register
    BRR_OFFSET = 0x28      # Bit reset register

    # Computed GPIO register addresses. The per-port/per-register properties
    # below are thin conveniences over _reg(port, offset); add more as needed
    # rather than reintroducing the hand-written cross product.
    @property
    def GPIOA_MODER(self): return self._reg("A", self.MODER_OFFSET)
    @property
    def GPIOA_IDR(self): return self._reg("A", self.IDR_OFFSET)
    @property
    def GPIOA_ODR(self): return self._reg("A", self.ODR_OFFSET)

    @property
    def GPIOB_MODER(self): return self._reg("B", self.MODER_OFFSET)
    @property
    def GPIOB_IDR(self): return self._reg("B", self.IDR_OFFSET)
    @property
    def GPIOB_ODR(self): return self._reg("B", self.ODR_OFFSET)

    @property
    def GPIOF_MODER(self): return self._reg("F", self.MODER_OFFSET)
    @property
    def GPIOF_IDR(self): return self._reg("F", self.IDR_OFFSET)
    @property
    def GPIOF_ODR(self): return self._reg("F", self.ODR_OFFSET)

    # Flash registers
    FLASH_ACR = 0x40022000
    FLASH_KEYR = 0x40022008
    FLASH_OPTKEYR = 0x4002200C
    FLASH_SR = 0x40022010
    FLASH_CR = 0x40022014
    FLASH_OPTR = 0x40022020
    FLASH_SDKR = 0x40022024
    FLASH_WRPR = 0x4002202C
    FLASH_TRIGGER = 0x40022080

    # Flash timing registers (for 24MHz operation)
    FLASH_TS0 = 0x40022100
    FLASH_TS1 = 0x40022104
    FLASH_TS2P = 0x40022108
    FLASH_TPS3 = 0x4002210C
    FLASH_TS3 = 0x40022110
    FLASH_PERTPE = 0x40022114
    FLASH_SMERTPE = 0x40022118
    FLASH_PRGTPE = 0x4002211C
    FLASH_PRETPE = 0x40022120

    # Flash keys
    FLASH_KEY1 = 0x45670123
    FLASH_KEY2 = 0xCDEF89AB
    OPTKEY1 = 0x08192A3B
    OPTKEY2 = 0x4C5D6E7F

    # Flash control bits
    FLASH_CR_LOCK = (1 << 31)
    FLASH_CR_OPTLOCK = (1 << 30)
    FLASH_CR_OBL_LAUNCH = (1 << 27)
    FLASH_CR_EOPIE = (1 << 24)
    FLASH_CR_PGSTRT = (1 << 19)
    FLASH_CR_OPTSTRT = (1 << 17)
    FLASH_CR_SER = (1 << 11)
    FLASH_CR_OPTER = (1 << 5)
    FLASH_CR_OPTPG = (1 << 4)
    FLASH_CR_PER = (1 << 1)
    FLASH_CR_PG = (1 << 0)

    # Flash status bits
    FLASH_SR_BSY = (1 << 16)
    FLASH_SR_OPTVERR = (1 << 15)
    FLASH_SR_WRPERR = (1 << 4)
    FLASH_SR_EOP = (1 << 0)

    # RCC registers
    RCC_BASE = 0x40021000
    RCC_CR = 0x40021000
    RCC_ICSCR = 0x40021004
    RCC_IOPENR = RCC_BASE + 0x34
    RCC_APBENR1 = RCC_BASE + 0x3C
    RCC_APBENR2 = RCC_BASE + 0x40

    # RCC bits
    RCC_CR_HSIRDY = (1 << 10)
    RCC_ICSCR_HSI_FS_Mask = 0x0000E000
    RCC_ICSCR_HSI_FS_24MHz = 0x00008000
    RCC_ICSCR_HSI_TRIM_Mask = 0x00001FFF

    # System Control Block (for reset)
    SCB_AIRCR = 0xE000ED0C  # Application Interrupt and Reset Control Register

    # Default system clock (HSI)
    DEFAULT_SYSCLK_HZ = 24_000_000  # 24 MHz HSI

    # DBGMCU
    DBGMCU_BASE = 0x40015800
    DBGMCU_CR = 0x40015804
    DBGMCU_APBFZ1 = 0x40015808
    DBGMCU_APBFZ2 = 0x4001580C

    # Watchdog
    IWDG_BASE = 0x40003000
    IWDG_KR = 0x40003000
    IWDG_PR = 0x40003004
    IWDG_RLR = 0x40003008

    # ADC (Analog to Digital Converter)
    ADC_BASE = 0x40012400
    ADC_ISR = 0x40012400      # Interrupt and status register
    ADC_IER = 0x40012404      # Interrupt enable register
    ADC_CR = 0x40012408       # Control register
    ADC_CFGR1 = 0x4001240C    # Configuration register 1
    ADC_CFGR2 = 0x40012410    # Configuration register 2
    ADC_SMPR = 0x40012414     # Sampling time register
    ADC_TR = 0x40012420       # Analog watchdog threshold register
    ADC_CHSELR = 0x40012428   # Channel selection register
    ADC_DR = 0x40012440       # Data register
    ADC_CCSR = 0x40012444     # Calibration config and status register
    ADC_CCR = 0x40012708      # Common configuration register

    # ADC Control register (CR) bits
    ADC_CR_ADEN = (1 << 0)     # ADC enable
    ADC_CR_ADSTART = (1 << 2)  # ADC start conversion
    ADC_CR_ADSTP = (1 << 4)    # ADC stop conversion
    ADC_CR_ADCAL = (1 << 31)   # ADC calibration

    # ADC Configuration register 1 (CFGR1) bits
    ADC_CFGR1_RES_12BIT = (0b00 << 3)  # 12-bit resolution (default)
    ADC_CFGR1_RES_10BIT = (0b01 << 3)  # 10-bit resolution
    ADC_CFGR1_RES_8BIT = (0b10 << 3)   # 8-bit resolution
    ADC_CFGR1_RES_6BIT = (0b11 << 3)   # 6-bit resolution
    ADC_CFGR1_RES_MASK = (0b11 << 3)   # Resolution mask
    ADC_CFGR1_CONT = (1 << 13)         # Continuous conversion mode

    # ADC Status register (ISR) bits
    # Note: PY32F003 does NOT have ADRDY bit (bit 0 is reserved)
    ADC_ISR_EOSMP = (1 << 1)   # End of sampling flag
    ADC_ISR_EOC = (1 << 2)     # End of conversion
    ADC_ISR_EOSEQ = (1 << 3)   # End of sequence
    ADC_ISR_OVR = (1 << 4)     # Overrun
    ADC_ISR_AWD = (1 << 7)     # Analog watchdog flag

    # ADC channels (pin mapping)
    # CH0-CH7: PA0-PA7
    # CH8-CH9: PB0-PB1
    # CH10: Internal temperature sensor
    # CH11: Internal voltage reference (VREFINT)
    # CH12: PA13 (SWDIO)
    # CH13: PA14 (SWCLK)
    ADC_CHANNEL_0 = (1 << 0)   # PA0
    ADC_CHANNEL_1 = (1 << 1)   # PA1
    ADC_CHANNEL_2 = (1 << 2)   # PA2
    ADC_CHANNEL_3 = (1 << 3)   # PA3
    ADC_CHANNEL_4 = (1 << 4)   # PA4
    ADC_CHANNEL_5 = (1 << 5)   # PA5
    ADC_CHANNEL_6 = (1 << 6)   # PA6
    ADC_CHANNEL_7 = (1 << 7)   # PA7
    ADC_CHANNEL_8 = (1 << 8)   # PB0
    ADC_CHANNEL_9 = (1 << 9)   # PB1
    ADC_CHANNEL_TEMPSENSOR = (1 << 10)  # Internal temperature sensor
    ADC_CHANNEL_VREFINT = (1 << 11)     # Internal voltage reference
    ADC_CHANNEL_12 = (1 << 12) # PA13 (SWDIO)
    ADC_CHANNEL_13 = (1 << 13) # PA14 (SWCLK)

    # ARM Cortex-M System Control Block
    AIRCR = 0xE000ED0C
    AIRCR_VECTKEY = 0x05FA0000
    AIRCR_SYSRESETREQ = 0x04

    # Factory calibration addresses
    HSI_TRIM_24MHZ_ADDR = 0x1FFF0F10
    FLASH_CAL_BASE1 = 0x1FFF0F1C + (4 * 0x14)
    FLASH_CAL_BASE2 = 0x1FFF0F20 + (4 * 0x14)
    FLASH_CAL_BASE3 = 0x1FFF0F24 + (4 * 0x14)
    FLASH_CAL_BASE4 = 0x1FFF0F28 + (4 * 0x14)
    FLASH_CAL_BASE5 = 0x1FFF0F2C + (4 * 0x14)

    # Option bytes
    OB_BASE = 0x1FFF0E80

    # ========================================================================
    # Initialization
    # ========================================================================

    # Process-wide singleton guard. Only one *live* (unclosed) instance may
    # exist at a time: _quick_connect monkeypatches RSP.fetchOK/readpkt at the
    # class level and saves the originals per-instance, so two overlapping
    # instances would clobber each other's save/restore and corrupt the patch
    # state. The lock makes the check-and-set atomic across threads. Closing an
    # instance releases the guard, so sequential `with PY32F003() as mcu:`
    # blocks are fine -- only concurrent ones are rejected.
    _live_instance = None
    _live_lock = threading.Lock()

    def __init__(self, device=None, verbose=False):
        """Initialize connection to PY32F003/F030 MCU via Black Magic Probe or TCP GDB

        Only one live (unclosed) instance is permitted per process; constructing
        a second one while the first is still open raises RuntimeError.

        Args:
            device: Device path, glob pattern, TCP address, or None for auto-detect
                   Examples:
                     - Serial: '/dev/cu.usbmodem101', '/dev/cu.usbmodem*', None
                     - TCP: 'localhost:2331', '192.168.1.100:3333'
            verbose: Enable verbose output from pyrsp
        """
        # Claim the singleton slot before touching the probe or the global RSP
        # patches. Mark closed up-front so a failure here leaves a coherent,
        # already-"closed" object that releases nothing it never held.
        self._closed = True
        with PY32F003._live_lock:
            live = PY32F003._live_instance
            if live is not None and not live._closed:
                raise RuntimeError(
                    "A PY32F003 connection is already open in this process; "
                    "close it before opening another (concurrent instances "
                    "would corrupt the shared RSP monkeypatch state).")
            PY32F003._live_instance = self

        self.verbose = verbose

        # Store original methods before patching (will be restored on close)
        self._original_fetchOK = None
        self._original_readpkt = None

        try:
            self.device = self._detect_device(device)
            self.rsp = self._quick_connect()
        except BaseException:
            # Connection failed: release the slot so a retry can construct.
            with PY32F003._live_lock:
                if PY32F003._live_instance is self:
                    PY32F003._live_instance = None
            raise

        self._closed = False

        # Register this connection for automatic cleanup on interpreter exit
        _active_connections.add(self)

    def _is_tcp_address(self, device):
        """Check if device string is a TCP address (hostname:port or ip:port)

        Args:
            device: Device string to check

        Returns:
            bool: True if device is a TCP address format
        """
        if ":" not in device:
            return False

        # Split on last colon to handle IPv6 addresses
        parts = device.rsplit(":", 1)
        if len(parts) != 2:
            return False

        # Check if port is a valid number
        try:
            port = int(parts[1])
            return 1 <= port <= 65535
        except ValueError:
            return False

    def _verify_gdb_device(self, device_path):
        """Verify that a device responds to GDB remote serial protocol

        Args:
            device_path: Path to device to test

        Returns:
            bool: True if device responds to GDB commands, False otherwise
        """
        # Method 1: Try simple serial test first
        try:
            import serial
            ser = serial.Serial(device_path, 115200, timeout=0.5)

            # Clear any pending data
            ser.reset_input_buffer()

            # Try simplest GDB command: '?' (query halt reason)
            # Checksum calculation: sum('?') & 0xFF = 0x3F
            ser.write(b"$?#3f")
            ser.flush()
            time.sleep(0.1)

            response = ser.read(200)
            ser.close()

            if self.verbose and response:
                print(f"    Response ({len(response)} bytes): {response[:60]}")

            # Check for valid GDB response patterns
            # BMP typically responds with: +$T05...#XX or similar
            if len(response) > 2 and (b"$T" in response or b"$S" in response or
                                       b"+$" in response or response.startswith(b"$")):
                return True

        except Exception as e:
            if self.verbose:
                print(f"    Serial test failed: {e}")

        # Method 2: Try actual pyrsp connection (slower but most reliable)
        try:
            if self.verbose:
                print(f"    Trying full connection test...")

            # Try to actually connect - this is the most reliable test
            test_rsp = CortexM3(device_path, elffile=None, verbose=False)
            test_rsp.close()

            if self.verbose:
                print(f"    Full connection succeeded!")
            return True

        except Exception as e:
            if self.verbose:
                print(f"    Connection test failed: {e}")
            return False

    def _first_responding_device(self, patterns):
        """Return the first globbed device that responds to GDB, or None.

        Each pattern is expanded with glob and the matches tried in sorted
        order; the first one that passes _verify_gdb_device wins.
        """
        for pattern in patterns:
            devices = sorted(_glob.glob(pattern))
            if self.verbose and devices:
                print(f"Found {len(devices)} device(s) matching {pattern}")
            for dev in devices:
                if self.verbose:
                    print(f"  Trying {dev}...")
                if self._verify_gdb_device(dev):
                    if self.verbose:
                        print(f"  ✓ Verified GDB device: {dev}")
                    return dev
        return None

    def _detect_device(self, device):
        """Auto-detect Black Magic Probe device or validate TCP address

        Args:
            device: Device path, glob pattern, TCP address, or None
                   If None or glob finds nothing, defaults to localhost:1337

        Returns:
            str: Resolved device path or TCP address (defaults to localhost:1337)
        """
        # If device is a TCP address, return it directly
        if device and self._is_tcp_address(device):
            if self.verbose:
                print(f"Using TCP GDB connection: {device}")
            return device

        if device is None:
            # Auto-detect across the common serial patterns.
            patterns = [
                "/dev/cu.usbmodem*",     # macOS
                "/dev/ttyACM*",          # Linux
                "/dev/ttyBmpGdb",        # Linux with udev rule
            ]
            dev = self._first_responding_device(patterns)
            if dev is not None:
                return dev
            # No serial devices found - default to localhost:1337 (probe-rs gdb server)
            if self.verbose:
                print("No serial Black Magic Probe found, defaulting to localhost:1337")
            return "localhost:1337"

        if "*" in device or "?" in device:
            # User-supplied glob pattern.
            dev = self._first_responding_device([device])
            if dev is not None:
                return dev
            if not _glob.glob(device):
                # No devices match glob pattern - default to localhost:1337
                if self.verbose:
                    print(f"No devices found matching pattern '{device}', defaulting to localhost:1337")
                return "localhost:1337"
            raise RuntimeError(f"Found devices matching {device}, but none responded to GDB")

        # Specific device path provided - verify it
        if self.verbose:
            print(f"Verifying device: {device}")
        if not self._verify_gdb_device(device):
            raise RuntimeError(f"Device {device} does not respond to GDB commands")

        return device

    def _quick_connect(self):
        """Connect to device with RSP monkeypatches

        This applies two monkeypatches:
        1. fetchOK - allows halt responses (T packets) to be accepted
        2. readpkt - automatically decodes GDB RLE encoding in responses

        The patches remain active for the lifetime of this connection and are
        restored when close() is called.
        """
        # Store original methods so we can restore them later
        self._original_fetchOK = RSP.fetchOK
        self._original_readpkt = RSP.readpkt

        # Capture original methods in closure for patched functions
        original_readpkt = self._original_readpkt

        def patched_fetchOK(self, data, ok=b"OK"):
            res = self.fetch(data)
            if ok.startswith(b"T") and res.startswith(ok):
                return
            if res != ok:
                raise ValueError(res)

        def patched_readpkt(self, timeout=0):
            """Read packet and automatically decode GDB RLE if present

            GDB uses RLE encoding where '*' followed by a character indicates
            repetition. This must be decoded before unhex() is called.
            """
            # Call original readpkt using the captured reference
            res = original_readpkt(self, timeout)

            # If result is empty or None, return as-is
            if not res:
                return res

            # Check if RLE encoding is present (contains '*')
            if b"*" in res:
                # Decode from bytes to string for RLE processing
                try:
                    res_str = res.decode("ascii")
                    decoded_str = gdb_rle_decode(res_str)
                    res = decoded_str.encode("ascii")
                except Exception:
                    # If decoding fails, return original (safer than crashing)
                    pass

            return res

        # Apply both patches - they will remain active until close() is called
        RSP.fetchOK = patched_fetchOK
        RSP.readpkt = patched_readpkt

        if self.verbose:
            print(f"Connecting to Black Magic Probe at {self.device}...")
        rsp = CortexM3(self.device, elffile=None, verbose=self.verbose)
        if self.verbose:
            print("Connected!")
        return rsp

    # ========================================================================
    # Context Manager Support
    # ========================================================================

    def __enter__(self):
        """Context manager entry"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - close connection"""
        self.close()
        return False

    def close(self):
        """Close connection to device

        IMPORTANT: This method attempts to resume the CPU and clear debug halt
        state before disconnecting. This prevents the device from being left in
        an unrecoverable halted state.
        """
        if self._closed:
            return  # Already closed, don't run cleanup twice

        self._closed = True

        # Cleanup is best-effort and hard-bounded in wall-clock time. Once the
        # firmware is running (e.g. after --init-clocks reconfigures clocks /
        # the rail browns out), the target stops answering the probe. pyrsp's
        # read_ack has an UNBOUNDED first loop -- `while not res: res =
        # port.read()` -- with no retry decrement and no timeout escape, so on a
        # dead target (port.read() keeps returning b'') it spins forever.
        # Shrinking the serial timeout or retry count cannot help: the loop
        # never checks either. The only reliable way to abort a stuck blocking
        # read is to close the serial port from another thread, which makes the
        # in-flight read() raise. So we run each cleanup op under a watchdog
        # that force-closes the underlying pyserial object if the op overruns.
        PER_OP_TIMEOUT = 0.5  # seconds per cleanup op

        def _run_bounded(label, fn):
            """Run fn() in a daemon thread; if it overruns PER_OP_TIMEOUT,
            force-close the serial port to unblock any stuck read() and give up
            on this op. Returns True if fn completed within the budget.
            """
            done = threading.Event()
            err = {}

            def _worker():
                try:
                    fn()
                except Exception as e:  # noqa: BLE001 - best-effort cleanup
                    err["e"] = e
                finally:
                    done.set()

            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            if not done.wait(PER_OP_TIMEOUT):
                # Stuck (almost certainly in read_ack's unbounded loop). Close
                # the real serial port to break the blocking read(); the worker
                # thread will then raise and exit on its own.
                if self.verbose:
                    print(f"Warning: {label} timed out; aborting (target unresponsive)")
                try:
                    self.rsp.port.port.close()
                except Exception:
                    pass
                return False
            if "e" in err:
                if self.verbose:
                    print(f"Warning: {label}: {err['e']}")
                return False
            return True

        def _clear_dbg_stop():
            # Clear DBG_STOP bit in DBGMCU_CR to prevent persistent halt state
            # so the device can run normally after reset.
            dbgmcu_cr = self.read_u32(self.DBGMCU_CR)
            if dbgmcu_cr & (1 << 1):  # DBG_STOP bit set
                dbgmcu_cr &= ~(1 << 1)  # Clear DBG_STOP
                self.write_u32(self.DBGMCU_CR, dbgmcu_cr)
                if self.verbose:
                    print("Cleared DBG_STOP bit")

        def _resume():
            if self.verbose:
                print("Resuming CPU before disconnect...")
            self.resume()
            time.sleep(0.05)  # Brief delay to ensure resume takes effect

        # If the DBG_STOP op times out it has already force-closed the port, so
        # skip the resume rather than spinning the watchdog a second time.
        if _run_bounded("clear DBG_STOP", _clear_dbg_stop):
            _run_bounded("resume CPU", _resume)

        # Close the underlying serial port DIRECTLY. Do NOT call
        # self.rsp.port.close(self.rsp): pyrsp's BlackMagic.close() first does
        # rsp.fetchOK(b'D') (a detach handshake) which re-enters read_ack's
        # unbounded `while not res: port.read()` loop and hangs the main thread
        # forever on an unresponsive target -- exactly the hang we are fixing.
        # We only need the OS to drop the port; the probe detaches on its own.
        try:
            self.rsp.port.port.close()
        except Exception:
            pass

        # Restore original RSP methods if we patched them
        if self._original_fetchOK is not None:
            RSP.fetchOK = self._original_fetchOK
        if self._original_readpkt is not None:
            RSP.readpkt = self._original_readpkt

        # Release the process-wide singleton slot so a new instance can be
        # constructed. Guard against clobbering a slot another instance already
        # reclaimed.
        with PY32F003._live_lock:
            if PY32F003._live_instance is self:
                PY32F003._live_instance = None

    # ========================================================================
    # Memory Access
    # ========================================================================

    def _read(self, width, address):
        """Read a little-endian unsigned integer of `width` bytes from memory."""
        data = self.rsp.dump(width, address)
        return int.from_bytes(data, byteorder="little")

    def _write(self, width, address, value):
        """Write `value` as a little-endian unsigned integer of `width` bytes."""
        self.rsp.store(value.to_bytes(width, byteorder="little"), address)

    def read_u32(self, address):
        """Read 32-bit value from memory."""
        return self._read(4, address)

    def read_u16(self, address):
        """Read 16-bit value from memory."""
        return self._read(2, address)

    def read_u8(self, address):
        """Read 8-bit value from memory."""
        return self._read(1, address)

    def write_u32(self, address, value):
        """Write 32-bit value to memory."""
        self._write(4, address, value)

    def write_u16(self, address, value):
        """Write 16-bit value to memory."""
        self._write(2, address, value)

    def write_u8(self, address, value):
        """Write 8-bit value to memory."""
        self._write(1, address, value)

    def dump_memory(self, address, size):
        """Read block of memory

        Args:
            address: Starting memory address
            size: Number of bytes to read

        Returns:
            bytes: Memory contents
        """
        return self.rsp.dump(size, address)

    # ========================================================================
    # CPU Control
    # ========================================================================

    def halt(self):
        """Halt CPU execution
        """
        self.rsp.port.write(b"\x03")  # Send Ctrl+C
        time.sleep(0.05)
        try:
            self.rsp.readpkt(timeout=0.5)
        except Exception:
            pass

    def resume(self):
        """Resume CPU execution
        """
        self.rsp.send(b"c")

    def read_pc(self):
        """Read current Program Counter (PC) value

        Returns:
            int: Current PC address
        """
        self.rsp.refresh_regs()
        return int(self.rsp.regs["pc"], 16)

    def read_register(self, reg_name):
        """Read any CPU register value

        Args:
            reg_name: Register name (e.g., 'r0', 'r1', 'sp', 'lr', 'pc')

        Returns:
            int: Register value
        """
        self.rsp.refresh_regs()
        return int(self.rsp.regs[reg_name], 16)

    def write_register(self, reg_name, value):
        """Write value to CPU register

        Args:
            reg_name: Register name (e.g., 'r0', 'r1', 'sp', 'lr', 'pc')
            value: Value to write (int)
        """
        self.rsp.set_reg(reg_name, value)

    def dump_registers(self):
        """Print all CPU registers
        """
        self.rsp.dump_regs()

    def read_current_instruction(self, disassemble=True):
        """Read instruction at current PC and optionally disassemble

        Args:
            disassemble: If True, attempt to disassemble instruction

        Returns:
            dict: {'pc': int, 'bytes': bytes, 'disasm': str (if available)}
        """
        pc = self.read_pc()

        # Read first 2 bytes (minimum instruction size in Thumb)
        instr_bytes = self.dump_memory(pc, 2)
        first_half = int.from_bytes(instr_bytes, "little")

        # Check if it's a 32-bit Thumb instruction
        # 32-bit instructions have first halfword with bits [15:11] = 0b11101, 0b11110, or 0b11111
        is_32bit = ((first_half & 0xE000) == 0xE000) and ((first_half & 0x1800) != 0x0000)

        if is_32bit:
            # Read additional 2 bytes
            instr_bytes = self.dump_memory(pc, 4)

        result = {
            "pc": pc,
            "bytes": instr_bytes,
            "size": len(instr_bytes),
        }

        if disassemble:
            try:
                # Try using capstone for disassembly
                import capstone
                md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
                md.detail = True

                for insn in md.disasm(instr_bytes, pc):
                    result["disasm"] = f"{insn.mnemonic} {insn.op_str}"
                    result["mnemonic"] = insn.mnemonic
                    result["operands"] = insn.op_str
                    break
            except ImportError:
                # Capstone not available - decode common instructions manually
                if len(instr_bytes) == 2:
                    instr = int.from_bytes(instr_bytes, "little")

                    # Common 16-bit Thumb instructions
                    if instr == 0xBF30:
                        result["disasm"] = "wfi  (wait for interrupt)"
                    elif instr == 0xBF20:
                        result["disasm"] = "wfe  (wait for event)"
                    elif instr == 0xBF40:
                        result["disasm"] = "sev  (set event)"
                    elif instr == 0xBF00:
                        result["disasm"] = "nop"
                    elif (instr & 0xFE00) == 0xE000:
                        # Unconditional branch
                        offset = (instr & 0x7FF) << 1
                        if offset & 0x800:
                            offset |= 0xFFFFF000  # Sign extend
                        target = (pc + 4 + offset) & 0xFFFFFFFF
                        result["disasm"] = f"b    0x{target:08x}"
                    elif (instr & 0xFF00) == 0xBD00:
                        # Pop with PC
                        result["disasm"] = f"pop  {{...}} (return)"
                    else:
                        result["disasm"] = f"<0x{instr:04x}> (install capstone for full disassembly)"
                else:
                    instr = int.from_bytes(instr_bytes, "little")
                    result["disasm"] = f"<0x{instr:08x}> (install capstone for full disassembly)"

        return result

    def show_current_instruction(self):
        """Print current instruction at PC with disassembly
        """
        info = self.read_current_instruction(disassemble=True)

        hex_bytes = " ".join(f"{b:02x}" for b in info["bytes"])
        print(f"PC: 0x{info['pc']:08X}")
        print(f"Bytes: {hex_bytes}")

        if "disasm" in info:
            print(f"Instruction: {info['disasm']}")

        return info

    def reset(self, halt_immediately=False):
        """Reset MCU via GDB remote protocol

        Args:
            halt_immediately: If True, halt CPU immediately after reset
        """
        self.rsp.port.write(b"$R#52")
        time.sleep(0.05)
        try:
            self.rsp.readpkt(timeout=0.3)
        except Exception:
            pass

        if halt_immediately:
            time.sleep(0.01)
            self.halt()

    def reset_via_aircr(self):
        """Reset MCU via ARM AIRCR register (system reset)
        """
        self.write_u32(self.AIRCR, self.AIRCR_VECTKEY | self.AIRCR_SYSRESETREQ)

    def inject_and_run_shellcode(self, shellcode, ram_address=0x20000A00):
        """Inject shellcode into RAM and execute by setting PC

        This method:
        1. Resets the MCU to a known state
        2. Halts the CPU
        3. Writes shellcode to RAM
        4. Verifies the write
        5. Sets PC to the shellcode entry point (with Thumb bit set)
        6. Resumes execution

        Args:
            shellcode: Binary shellcode to inject (bytes)
            ram_address: Target RAM address (default: 0x20000A00)

        Example:
            >>> with PY32F003() as mcu:
            ...     shellcode = b'\\x01\\x20...'
            ...     mcu.inject_and_run_shellcode(shellcode)

        Note:
            The PC will be set to (ram_address | 0x01) to enable Thumb mode,
            which is required for Cortex-M processors.
        """
        print("\n" + "="*70)
        print("Injecting and Running Shellcode")
        print("="*70)
        print()

        # Reset to known state first
        print("[1] Resetting MCU to known state...")
        self.reset(halt_immediately=False)
        time.sleep(0.05)
        print("    ✓ MCU reset")
        print()

        # Halt CPU
        print("[2] Halting CPU...")
        self.halt()
        print("    ✓ CPU halted")
        print()

        # Write shellcode
        print(f"[3] Writing {len(shellcode)} bytes to 0x{ram_address:08X}...")
        self.rsp.store(shellcode, ram_address)

        # Verify
        verify = self.dump_memory(ram_address, len(shellcode))
        if verify == shellcode:
            print(f"    ✓ Shellcode written and verified")
        else:
            print(f"    ✗ Verification failed!")
            raise RuntimeError("Shellcode write verification failed")
        print()

        # Set PC (must have bit 0 set for Thumb mode)
        print("[4] Setting PC to shellcode entry...")
        pc_thumb = ram_address | 0x01

        # Read all registers (RLE will be auto-decoded if present)
        all_regs = self.rsp.fetch(b"g")
        decoded_hex = all_regs.decode("ascii")

        # Decode if RLE is present (fallback in case it wasn't auto-decoded)
        if "*" in decoded_hex:
            decoded_hex = clean_and_decode_gdb_response(decoded_hex)

        reg_bytes = bytearray(bytes.fromhex(decoded_hex))

        # Modify PC (register 15, offset 60)
        pc_bytes = pc_thumb.to_bytes(4, byteorder="little")
        reg_bytes[60:64] = pc_bytes

        # Write back
        reg_hex = reg_bytes.hex().encode("ascii")
        self.rsp.fetchOK(b"G" + reg_hex)
        print(f"    ✓ PC set to 0x{pc_thumb:08X}")
        print()

        # Resume
        print("[5] Resuming CPU...")
        self.resume()
        print("    ✓ Shellcode is now executing!")
        print()

        print("="*70)
        print("✓ Execution Started")
        print("="*70)
        print()

    # ========================================================================
    # GPIO Operations
    # ========================================================================

    @staticmethod
    def parse_gpio_pin(pin_spec):
        """Parse GPIO pin specification like "PA5" or "PB12"

        Args:
            pin_spec: Pin name (e.g., "PA5", "PB1")

        Returns:
            Tuple of (port_letter, pin_number)

        Example:
            >>> PY32F003.parse_gpio_pin("PA5")
            ('A', 5)
        """
        match = re.match(r"P([A-F])(\d+)", pin_spec.upper())
        if not match:
            raise ValueError(f"Invalid GPIO pin: {pin_spec}. Expected format: PA5, PB12, etc.")

        port = match.group(1)
        pin = int(match.group(2))

        valid_ports = ["A", "B", "C", "D", "F"]
        if port not in valid_ports:
            raise ValueError(f"Invalid GPIO port: {port}. Valid ports: {valid_ports}")

        if pin > 15:
            raise ValueError(f"Invalid pin number: {pin}. Must be 0-15")

        return (port, pin)

    def _get_gpio_base(self, port):
        """Get GPIO base address from port letter

        Args:
            port: Port letter ('A', 'B', or 'F')

        Returns:
            int: GPIO base address
        """
        port = port.upper()
        bases = {
            "A": self.GPIOA_BASE,
            "B": self.GPIOB_BASE,
            "F": self.GPIOF_BASE,
        }
        if port not in bases:
            raise ValueError(f"Invalid port '{port}'. Must be A, B, or F")
        return bases[port]

    def _reg(self, port, offset):
        """Absolute address of a GPIO register: base(port) + offset."""
        return self._get_gpio_base(port) + offset

    def gpio_set_mode(self, port, pin, mode):
        """Set GPIO pin mode

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)
            mode: Mode value (0=input, 1=output, 2=alternate, 3=analog)
        """
        base = self._get_gpio_base(port)
        moder_addr = base + self.MODER_OFFSET

        moder = self.read_u32(moder_addr)
        moder &= ~(0x3 << (pin * 2))  # Clear mode bits
        moder |= (mode & 0x3) << (pin * 2)  # Set new mode
        self.write_u32(moder_addr, moder)

    def gpio_set_output(self, port, pin):
        """Configure GPIO pin as output

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)
        """
        self.gpio_set_mode(port, pin, 1)

    def gpio_set_input(self, port, pin):
        """Configure GPIO pin as input

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)
        """
        self.gpio_set_mode(port, pin, 0)

    def gpio_set_pull(self, port, pin, pull_mode):
        """Configure GPIO pin pull-up/pull-down resistor

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)
            pull_mode: Pull resistor configuration:
                      0 = No pull-up/pull-down (floating)
                      1 = Pull-up
                      2 = Pull-down
                      3 = Reserved (don't use)
        """
        if pull_mode not in (0, 1, 2):
            raise ValueError(f"Invalid pull_mode {pull_mode}. Must be 0 (none), 1 (pull-up), or 2 (pull-down)")

        base = self._get_gpio_base(port)
        pupdr_addr = base + self.PUPDR_OFFSET

        pupdr = self.read_u32(pupdr_addr)
        pupdr &= ~(0x3 << (pin * 2))  # Clear pull bits for this pin
        pupdr |= (pull_mode & 0x3) << (pin * 2)  # Set new pull mode
        self.write_u32(pupdr_addr, pupdr)

    def gpio_set_pull_up(self, port, pin):
        """Enable pull-up resistor on GPIO pin

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)
        """
        self.gpio_set_pull(port, pin, 1)

    def gpio_set_pull_down(self, port, pin):
        """Enable pull-down resistor on GPIO pin

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)
        """
        self.gpio_set_pull(port, pin, 2)

    def gpio_set_pull_none(self, port, pin):
        """Disable pull-up/pull-down resistors on GPIO pin (floating)

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)
        """
        self.gpio_set_pull(port, pin, 0)

    def gpio_set_high(self, port, pin):
        """Set GPIO pin output HIGH

        Uses BSRR register for atomic bit-set operation (more efficient and safer
        than read-modify-write on ODR).

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)
        """
        base = self._get_gpio_base(port)
        bsrr_addr = base + self.BSRR_OFFSET

        # BSRR bits [15:0] set corresponding ODR bits
        self.write_u32(bsrr_addr, 1 << pin)

    def gpio_set_low(self, port, pin):
        """Set GPIO pin output LOW

        Uses BRR (Bit Reset Register) at offset 0x28.
        Writing 1 to bit (pin) clears the corresponding ODR bit.
        """
        base = self._get_gpio_base(port)
        brr_addr = base + self.BRR_OFFSET

        # Writing 1 to bit 'n' in BRR clears bit 'n' in ODR
        self.write_u32(brr_addr, 1 << pin)

    def gpio_toggle(self, port, pin):
        """Toggle GPIO pin output state

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)

        Returns:
            int: New pin state (0 or 1)
        """
        current = self.gpio_read_output(port, pin)
        if current:
            self.gpio_set_low(port, pin)
            return 0
        else:
            self.gpio_set_high(port, pin)
            return 1

    def gpio_read_input(self, port, pin):
        """Read GPIO pin input state

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)

        Returns:
            int: Pin state (0 or 1)
        """
        base = self._get_gpio_base(port)
        idr_addr = base + self.IDR_OFFSET

        idr = self.read_u32(idr_addr)
        return (idr >> pin) & 1

    def gpio_read_output(self, port, pin):
        """Read GPIO pin output state

        Args:
            port: Port letter ('A', 'B', or 'F')
            pin: Pin number (0-15)

        Returns:
            int: Pin state (0 or 1)
        """
        base = self._get_gpio_base(port)
        odr_addr = base + self.ODR_OFFSET

        odr = self.read_u32(odr_addr)
        return (odr >> pin) & 1

    def gpio_write_port(self, port, value):
        """Write entire GPIO port ODR register

        Args:
            port: Port letter ('A', 'B', or 'F')
            value: 16-bit value to write
        """
        base = self._get_gpio_base(port)
        odr_addr = base + self.ODR_OFFSET
        self.write_u32(odr_addr, value & 0xFFFF)

    def gpio_read_port(self, port, use_odr=False):
        """Read entire GPIO port register

        Args:
            port: Port letter ('A', 'B', or 'F')
            use_odr: If True, read ODR (output), else read IDR (input)

        Returns:
            int: 16-bit port value
        """
        base = self._get_gpio_base(port)
        reg_addr = base + (self.ODR_OFFSET if use_odr else self.IDR_OFFSET)
        return self.read_u32(reg_addr) & 0xFFFF

    # ========================================================================
    # Watchdog
    # ========================================================================

    def pet_watchdog(self):
        """Pet the independent watchdog (IWDG) to prevent reset
        Silently ignores errors if watchdog is not enabled
        """
        try:
            self.write_u32(self.IWDG_KR, 0xAAAA)
        except Exception:
            pass

    def extend_watchdog(self):
        """Configure watchdog for maximum timeout (~26 seconds)
        """
        try:
            self.write_u32(self.IWDG_KR, 0x5555)  # Unlock
            time.sleep(0.01)
            self.write_u32(self.IWDG_PR, 0x7)     # Max prescaler
            time.sleep(0.01)
            self.write_u32(self.IWDG_RLR, 0xFFF)  # Max reload
            time.sleep(0.01)
            self.write_u32(self.IWDG_KR, 0xAAAA)  # Reload
            if self.verbose:
                print("Watchdog timeout extended to ~26 seconds")
        except Exception as e:
            if self.verbose:
                print(f"Warning: Watchdog config failed: {e}")

    # ========================================================================
    # RCC / Clock Configuration
    # ========================================================================

    def enable_debug_clock(self):
        """Enable DBGMCU peripheral clock (Required to write DBG registers)
        """
        # Read RCC_APBENR1 (APB Peripheral Clock Enable Register 1)
        apbenr1 = self.read_u32(self.RCC_APBENR1)

        # Check Bit 27 (DBGEN)
        if not (apbenr1 & (1 << 27)):
            if self.verbose:
                print("Enabling DBGMCU peripheral clock...")
            # Set Bit 27
            self.write_u32(self.RCC_APBENR1, apbenr1 | (1 << 27) | (1 << 28))

            # Brief delay to allow clock to stabilize
            time.sleep(0.01)

    def enable_gpio_clocks(self):
        """Enable all GPIO peripheral clocks (GPIOA, GPIOB, GPIOF)
        """
        iopenr = self.read_u32(self.RCC_IOPENR)
        iopenr |= (1 << 0) | (1 << 1) | (1 << 5)  # GPIOA, GPIOB, GPIOF
        self.write_u32(self.RCC_IOPENR, iopenr)

    def disable_chargers_bd0053(self):
        """Disable the two LiPo chargers on a BD0053_v05 board.

        BD0053 runs the MCU straight off the LiPo (no regulator), so charger
        inrush can brown out VDD mid-flash -- showing up as "SWD access
        resulted in fault, retrying" during scan and a vFlashWrite that dies
        right after the first erase. Each charger has a Current-program pin
        that, driven high, cuts the charge current (overriding its external
        ~2.4k pull-down):
            U4 charger -> PF1
            U1 charger -> PB4
        Driving these high is BD0053-specific; do not call it for other boards.

        The core must be halted (we're attached via the probe). We set each pin
        to push-pull output and drive it high via BSRR.
        """
        # Make sure GPIOB/GPIOF clocks are on so the writes stick.
        iopenr = self.read_u32(self.RCC_IOPENR)
        iopenr |= (1 << 1) | (1 << 5)  # GPIOBEN, GPIOFEN
        self.write_u32(self.RCC_IOPENR, iopenr)

        # PB4: push-pull output, drive high.
        moder = self.read_u32(self.GPIOB_MODER)
        moder &= ~(0b11 << (4 * 2))   # clear MODER4
        moder |= (0b01 << (4 * 2))    # 01 = general-purpose output
        self.write_u32(self.GPIOB_MODER, moder)
        self.write_u32(self.GPIOB_BASE + self.BSRR_OFFSET, 1 << 4)  # set PB4

        # PF1: push-pull output, drive high.
        moder = self.read_u32(self.GPIOF_MODER)
        moder &= ~(0b11 << (1 * 2))   # clear MODER1
        moder |= (0b01 << (1 * 2))    # 01 = general-purpose output
        self.write_u32(self.GPIOF_MODER, moder)
        self.write_u32(self.GPIOF_BASE + self.BSRR_OFFSET, 1 << 1)  # set PF1

        if self.verbose:
            print("Disabled BD0053 chargers (PB4=1 [U1], PF1=1 [U4])")

    def enable_adc_clock(self):
        """Enable ADC peripheral clock
        Required for ADC access during debug halt
        """
        apbenr2 = self.read_u32(self.RCC_APBENR2)
        apbenr2 |= (1 << 20)  # ADCEN (bit 20)
        self.write_u32(self.RCC_APBENR2, apbenr2)
        if self.verbose:
            print("ADC peripheral clock enabled")

    def configure_hsi_24mhz(self):
        """Configure HSI clock to 24MHz using factory calibration
        Required for proper flash programming timing
        """
        if self.verbose:
            print("Configuring HSI to 24MHz...")

        # Read factory trim for 24MHz
        hsi_trim_24mhz = self.read_u32(self.HSI_TRIM_24MHZ_ADDR)

        # Read current ICSCR
        icscr = self.read_u32(self.RCC_ICSCR)

        # Set HSI_FS to 24MHz
        icscr = (icscr & ~self.RCC_ICSCR_HSI_FS_Mask) | self.RCC_ICSCR_HSI_FS_24MHz

        # Set HSI_TRIM from factory calibration
        icscr = (icscr & ~self.RCC_ICSCR_HSI_TRIM_Mask) | (hsi_trim_24mhz & self.RCC_ICSCR_HSI_TRIM_Mask)

        # Write new ICSCR value
        self.write_u32(self.RCC_ICSCR, icscr)

        # Wait for HSI ready
        timeout = 1000
        for _ in range(timeout):
            cr = self.read_u32(self.RCC_CR)
            if cr & self.RCC_CR_HSIRDY:
                if self.verbose:
                    print("HSI 24MHz ready")
                return True
            time.sleep(0.001)

        raise RuntimeError("Timeout waiting for HSI ready")

    # ========================================================================
    # DBGMCU Configuration
    # ========================================================================

    def configure_debug_freeze(self):
        """Configure DBGMCU to freeze watchdog and timers during debug halt

        This requires:
        1. Enabling DBG_STOP in DBGMCU_CR (enables debug during STOP mode)
        2. Setting peripheral freeze bits in DBGMCU_APBFZ1 and DBGMCU_APBFZ2
        """
        if self.verbose:
            print("Configuring DBGMCU to freeze peripherals during debug halt...")
        self.enable_debug_clock()
        try:
            # Step 1: Enable debug during STOP mode in DBGMCU_CR
            # This is REQUIRED for APBFZ registers to work
            cr = self.read_u32(self.DBGMCU_CR)
            if self.verbose:
                print(f"Current DBGMCU_CR = 0x{cr:08x}")
            cr = self.read_u32(self.DBGMCU_CR)
            cr |= (1 << 1)  # DBG_STOP
            self.write_u32(self.DBGMCU_CR, cr)
            cr = self.read_u32(self.DBGMCU_CR)
            if self.verbose:
                print(f"Current DBGMCU_CR = 0x{cr:08x}")
            # Step 2: Read current APBFZ values
            apbfz1 = self.read_u32(self.DBGMCU_APBFZ1)
            apbfz2 = self.read_u32(self.DBGMCU_APBFZ2)

            if self.verbose:
                print(f"Current DBGMCU_APBFZ1 = 0x{apbfz1:08x}")
                print(f"Current DBGMCU_APBFZ2 = 0x{apbfz2:08x}")

            # Step 3: Configure APBFZ1 (APB1 peripherals)
            # Bit 12: DBG_IWDG_STOP - Freeze IWDG during halt
            # Bit 11: DBG_WWDG_STOP - Freeze WWDG during halt
            # Bit 10: DBG_RTC_STOP - Freeze RTC during halt
            # Bit 1: DBG_TIM3_STOP - Freeze TIM3 during halt
            apbfz1_new = 1<<12# apbfz1 | (1 << 12) | (1 << 11) | (1 << 10) | (1 << 1)
            self.write_u32(self.DBGMCU_APBFZ1, apbfz1_new)

            # Step 4: Configure APBFZ2 (APB2 peripherals)
            # Bit 18: DBG_TIM17_STOP - Freeze TIM17 during halt
            # Bit 17: DBG_TIM16_STOP - Freeze TIM16 during halt
            # Bit 15: DBG_TIM14_STOP - Freeze TIM14 during halt
            # Bit 11: DBG_TIM1_STOP - Freeze TIM1 during halt
            apbfz2_new = 1<<15|1<<11 # apbfz2 | (1 << 18) | (1 << 17) | (1 << 15) | (1 << 11)
            self.write_u32(self.DBGMCU_APBFZ2, apbfz2_new)

            # Step 5: Verify
            apbfz1_verify = self.read_u32(self.DBGMCU_APBFZ1)
            apbfz2_verify = self.read_u32(self.DBGMCU_APBFZ2)

            if self.verbose:
                print(f"New DBGMCU_APBFZ1 = 0x{apbfz1_verify:08x}")
                print(f"New DBGMCU_APBFZ2 = 0x{apbfz2_verify:08x}")

                if apbfz1_verify & (1 << 12):
                    print("✓ IWDG will freeze during halt")
                if apbfz1_verify & (1 << 11):
                    print("✓ WWDG will freeze during halt")
                if apbfz2_verify & ((1 << 11) | (1 << 15) | (1 << 17) | (1 << 18)):
                    print("✓ Timers will freeze during halt")

        except Exception as e:
            if self.verbose:
                print(f"Warning: DBGMCU access failed: {e}")

    # ========================================================================
    # Flash Operations
    # ========================================================================

    def flash_wait_not_busy(self, timeout=5.0):
        """Wait for flash operation to complete

        Args:
            timeout: Maximum time to wait in seconds

        Returns:
            int: Flash status register value
        """
        start = time.time()
        while time.time() - start < timeout:
            sr = self.read_u32(self.FLASH_SR)
            if not (sr & self.FLASH_SR_BSY):
                # Check for errors
                if sr & self.FLASH_SR_WRPERR:
                    raise RuntimeError(f"Flash write protection error! SR=0x{sr:08X}")
                return sr
            # Pet watchdog while waiting
            self.pet_watchdog()
            time.sleep(0.01)
        raise RuntimeError("Timeout waiting for Flash operation")

    def flash_clear_flags(self):
        """Clear flash status flags"""
        sr = self.read_u32(self.FLASH_SR)
        if sr & (self.FLASH_SR_EOP | self.FLASH_SR_WRPERR):
            self.write_u32(self.FLASH_SR, sr)

    def flash_unlock(self):
        """Unlock flash for programming
        """
        cr = self.read_u32(self.FLASH_CR)
        if cr & self.FLASH_CR_LOCK:
            print("Flash locked...")
        if self.verbose:
            print("Unlocking Flash...")

        self.write_u32(self.FLASH_KEYR, self.FLASH_KEY1)
        self.write_u32(self.FLASH_KEYR, self.FLASH_KEY2)

        cr = self.read_u32(self.FLASH_CR)
        if cr & self.FLASH_CR_LOCK:
            raise RuntimeError("Failed to unlock Flash")

        if self.verbose:
            print("Flash unlocked")

    def flash_unlock_option_bytes(self):
        """Unlock option bytes for modification
        """
        if self.verbose:
            print("Unlocking Option Bytes...")

        self.write_u32(self.FLASH_OPTKEYR, self.OPTKEY1)
        self.write_u32(self.FLASH_OPTKEYR, self.OPTKEY2)

        cr = self.read_u32(self.FLASH_CR)
        if cr & self.FLASH_CR_OPTLOCK:
            raise RuntimeError("Failed to unlock Option Bytes")

        if self.verbose:
            print("Option Bytes unlocked")

    def flash_configure_timing_24mhz(self):
        """Configure flash timing registers from factory calibration for 24MHz
        Must be called after configure_hsi_24mhz()
        """
        if self.verbose:
            print("Reading factory calibration values (24MHz)...")

        # Read factory calibration data
        cal1 = self.read_u32(self.FLASH_CAL_BASE1)
        cal2 = self.read_u32(self.FLASH_CAL_BASE2)
        cal3 = self.read_u32(self.FLASH_CAL_BASE3)
        cal4 = self.read_u32(self.FLASH_CAL_BASE4)
        cal5 = self.read_u32(self.FLASH_CAL_BASE5)

        if self.verbose:
            print(f"Factory cal: 0x{cal1:08X}, 0x{cal2:08X}, 0x{cal3:08X}, 0x{cal4:08X}, 0x{cal5:08X}")

        # Write timing parameters (exactly as FlashPrg.c does)
        self.write_u32(self.FLASH_TS0, (cal1 >> 0) & 0x000000FF)
        self.write_u32(self.FLASH_TS3, (cal1 >> 8) & 0x000000FF)
        self.write_u32(self.FLASH_TS1, (cal1 >> 16) & 0x000001FF)
        self.write_u32(self.FLASH_TS2P, (cal2 >> 0) & 0x000000FF)
        self.write_u32(self.FLASH_TPS3, (cal2 >> 16) & 0x000007FF)
        self.write_u32(self.FLASH_PERTPE, (cal3 >> 0) & 0x0001FFFF)
        self.write_u32(self.FLASH_SMERTPE, (cal4 >> 0) & 0x0001FFFF)
        self.write_u32(self.FLASH_PRGTPE, (cal5 >> 0) & 0x0000FFFF)
        self.write_u32(self.FLASH_PRETPE, (cal5 >> 16) & 0x0000FFFF)

        if self.verbose:
            print("Flash timing configured from factory calibration")

    def flash_erase_page(self, address):
        """Erase a flash sector (4KB on PY32F030)

        Note: PY32F030 uses sector erase (SER), not page erase (PER).
        Each sector is 4KB (4 pages of 1KB each).

        Args:
            address: Address within the sector to erase
        """
        # Clear EOP if set
        sr = self.read_u32(self.FLASH_SR)
        if sr & self.FLASH_SR_EOP:
            self.write_u32(self.FLASH_SR, self.FLASH_SR_EOP)

        # Set sector erase bit + EOPIE
        cr = self.read_u32(self.FLASH_CR)
        cr |= self.FLASH_CR_SER | self.FLASH_CR_EOPIE
        self.write_u32(self.FLASH_CR, cr)

        # Write to the sector address - triggers erase
        # Align to 4KB sector boundary
        sector_addr = address & ~(4096 - 1)
        self.write_u32(sector_addr, 0xFFFFFFFF)

        # Wait for completion
        self.flash_wait_not_busy()

        # Clear SER and EOPIE bits
        cr = self.read_u32(self.FLASH_CR)
        cr &= ~(self.FLASH_CR_SER | self.FLASH_CR_EOPIE)
        self.write_u32(self.FLASH_CR, cr)

    def flash_program_page_128(self, address, data):
        """Program a 128-byte flash page using correct 32-word sequence
        Matches ARM FlashPrg.c implementation exactly

        Args:
            address: Flash address to program (must be 128-byte aligned)
            data: Exactly 128 bytes to program
        """
        if len(data) != 128:
            raise ValueError(f"Data must be exactly 128 bytes, got {len(data)}")

        # Clear EOP flag if set
        sr = self.read_u32(self.FLASH_SR)
        if sr & self.FLASH_SR_EOP:
            self.write_u32(self.FLASH_SR, self.FLASH_SR_EOP)

        # Set PG and EOPIE bits
        cr = self.read_u32(self.FLASH_CR)
        cr |= self.FLASH_CR_PG | self.FLASH_CR_EOPIE
        self.write_u32(self.FLASH_CR, cr)

        # Write first 31 words (124 bytes)
        for i in range(31):
            offset = i * 4
            word = int.from_bytes(data[offset:offset+4], byteorder="little")
            self.write_u32(address + offset, word)

            # After writing 31st word (i==30), set PGSTRT
            if i == 30:
                cr = self.read_u32(self.FLASH_CR)
                cr |= self.FLASH_CR_PGSTRT
                self.write_u32(self.FLASH_CR, cr)

        # Write 32nd word (last 4 bytes) - triggers programming
        word_32 = int.from_bytes(data[124:128], byteorder="little")
        self.write_u32(address + 124, word_32)

        # Wait for BSY to clear
        self.flash_wait_not_busy()

        # Clear PG and EOPIE bits
        cr = self.read_u32(self.FLASH_CR)
        cr &= ~(self.FLASH_CR_PG | self.FLASH_CR_EOPIE)
        self.write_u32(self.FLASH_CR, cr)

    # ========================================================================
    # Option Bytes
    # ========================================================================

    def read_option_bytes(self):
        """Read option bytes register

        Returns:
            int: FLASH_OPTR value
        """
        return self.read_u32(self.FLASH_OPTR)

    def write_option_bytes(self, value):
        """Write option bytes (simplified interface)

        Args:
            value: New FLASH_OPTR value

        Note: This performs the complete sequence including unlock, write,
              trigger, and reload
        """
        # Unlock flash and option bytes
        self.flash_unlock()
        self.flash_unlock_option_bytes()

        # Write new value
        self.write_u32(self.FLASH_OPTR, value)

        # Set OPTSTRT
        cr = self.read_u32(self.FLASH_CR)
        cr |= self.FLASH_CR_OPTSTRT
        self.write_u32(self.FLASH_CR, cr)

        # Trigger programming
        self.write_u32(self.FLASH_TRIGGER, 0x00000000)

        # Wait for completion
        self.flash_wait_not_busy()

        # Reload option bytes
        cr = self.read_u32(self.FLASH_CR)
        cr |= self.FLASH_CR_OBL_LAUNCH
        self.write_u32(self.FLASH_CR, cr)

    # ========================================================================
    # High-Level Helper Functions
    # ========================================================================

    def prepare_for_interactive_debug(self, reset_first=True):
        """Prepare MCU for interactive debugging with unlimited halt time

        This function:
        - (Optional) Resets the MCU to known state
        - Halts the CPU
        - Enables GPIO clocks
        - Configures debug freeze (prevents watchdog during halt)
        - Extends watchdog timeout

        Args:
            reset_first: If True, reset MCU before configuring (recommended)
                        This ensures MCU is in a known state. Set to False if
                        you've already reset or want to preserve current state.
        """
        if self.verbose:
            print("\n" + "="*60)
            print("Preparing for interactive debugging...")
            print("="*60)

        # Reset first (critical for reliable GPIO clock configuration!)
        if reset_first:
            if self.verbose:
                print("\n[1] Resetting MCU to known state...")
            self.reset(halt_immediately=False)
            if self.verbose:
                print("    ✓ Reset complete")

        # Halt CPU
        if self.verbose:
            step = "[2]" if reset_first else "[1]"
            print(f"\n{step} Halting CPU...")
        self.halt()

        # Enable GPIO clocks
        if self.verbose:
            step = "[3]" if reset_first else "[2]"
            print(f"\n{step} Enabling GPIO clocks...")
        self.enable_gpio_clocks()

        # Enable ADC clock (required for ADC access during halt)
        if self.verbose:
            step = "[4]" if reset_first else "[3]"
            print(f"\n{step} Enabling ADC clock...")
        self.enable_adc_clock()
        # Configure debug freeze
        if self.verbose:
            step = "[5]" if reset_first else "[4]"
            print(f"\n{step} Configuring debug freeze...")
        self.configure_debug_freeze()

        # Extend watchdog
        if self.verbose:
            step = "[6]" if reset_first else "[5]"
            print(f"\n{step} Extending watchdog timeout...")
        self.extend_watchdog()

        if self.verbose:
            print("\n" + "="*60)
            print("Setup complete - ready for unlimited-time debugging!")
            print("="*60)

    def prepare_for_flash_programming(self):
        """Prepare MCU for flash programming

        This function:
        - Halts CPU
        - Configures HSI to 24MHz
        - Loads flash timing from factory calibration
        - Unlocks flash
        """
        if self.verbose:
            print("\n" + "="*60)
            print("Preparing for flash programming...")
            print("="*60)

        # Halt CPU
        if self.verbose:
            print("\n[1] Halting CPU...")
        self.halt()

        # Configure ACR
        if self.verbose:
            print("\n[2] Configuring Flash ACR...")
        self.write_u32(self.FLASH_ACR, 0)

        # Unlock flash
        if self.verbose:
            print("\n[3] Unlocking flash...")
        self.flash_unlock()

        # Configure HSI to 24MHz
        if self.verbose:
            print("\n[4] Configuring HSI to 24MHz...")
        self.configure_hsi_24mhz()

        # Configure flash timing
        if self.verbose:
            print("\n[5] Configuring flash timing...")
        self.flash_configure_timing_24mhz()

        if self.verbose:
            print("\n" + "="*60)
            print("Setup complete - ready for flash programming!")
            print("="*60)

    # ========================================================================
    # ADC Operations
    # ========================================================================

    def adc_enable(self):
        """Enable ADC peripheral

        Note: PY32F003 does not have an ADRDY flag - the ADC is ready to use
        after a brief stabilization delay following ADEN being set.
        """
        cr = self.read_u32(self.ADC_CR)

        # If already enabled, we are good
        if cr & self.ADC_CR_ADEN:
            if self.verbose:
                print("ADC already enabled")
            return

        # 1. Clear any pending ready flag (bit 0 is reserved in PY32F003, but harmless)
        self.write_u32(self.ADC_ISR, 1)

        # 2. Enable ADC
        cr |= self.ADC_CR_ADEN
        self.write_u32(self.ADC_CR, cr)

        # 3. Wait for stabilization
        # Hardware would set ADRDY if implemented, but since it's reserved,
        # we use a fixed delay (datasheet specifies ADC stabilization time)
        time.sleep(0.002)

        # Verify ADEN is set
        cr = self.read_u32(self.ADC_CR)
        if cr & self.ADC_CR_ADEN:
            if self.verbose:
                print("ADC enabled and ready")
        else:
            raise RuntimeError("Failed to enable ADC (ADEN not set)")

    def adc_disable(self):
        """Disable ADC peripheral

        Properly stops any ongoing conversion before disabling to prevent
        leaving the ADC in an undefined state.
        """
        cr = self.read_u32(self.ADC_CR)

        # Check if ADC is enabled
        if not (cr & self.ADC_CR_ADEN):
            if self.verbose:
                print("ADC already disabled")
            return

        # Stop any ongoing conversion first
        if cr & self.ADC_CR_ADSTART:
            cr |= self.ADC_CR_ADSTP
            self.write_u32(self.ADC_CR, cr)

            # Wait for ADSTART to clear
            timeout = 100
            for _ in range(timeout):
                cr = self.read_u32(self.ADC_CR)
                if not (cr & self.ADC_CR_ADSTART):
                    break
                time.sleep(0.001)

        # Disable ADC
        cr = self.read_u32(self.ADC_CR)
        cr &= ~self.ADC_CR_ADEN
        self.write_u32(self.ADC_CR, cr)

        # Wait for disable to take effect
        time.sleep(0.001)

        if self.verbose:
            print("ADC disabled")

    def adc_calibrate(self):
        """Calibrate ADC

        CRITICAL: ADC must be DISABLED (ADEN=0) before calibration can be performed.
        This is a hardware requirement - calibration will not work if ADC is enabled.

        After calibration completes, the hardware requires waiting at least 4 ADC
        clock cycles before enabling the ADC.
        """
        # 1. Ensure ADC is DISABLED (required for calibration)
        cr = self.read_u32(self.ADC_CR)
        if cr & self.ADC_CR_ADEN:
            if self.verbose:
                print("Disabling ADC for calibration...")
            self.adc_disable()

        # 2. Start calibration
        cr = self.read_u32(self.ADC_CR)
        cr |= self.ADC_CR_ADCAL
        self.write_u32(self.ADC_CR, cr)

        # 3. Wait for calibration to complete (ADCAL bit cleared by hardware)
        timeout = 1000
        for _ in range(timeout):
            cr = self.read_u32(self.ADC_CR)
            if not (cr & self.ADC_CR_ADCAL):
                if self.verbose:
                    print("ADC calibration complete")

                # 4. CRITICAL: Wait at least 4 ADC clock cycles after calibration
                # before enabling. 1ms is more than sufficient for any ADC clock.
                time.sleep(0.001)
                return
            time.sleep(0.001)

        raise RuntimeError("ADC calibration timeout")

    def adc_init(self, resolution_bits=12):
        """Initialize ADC with correct sequence

        Performs complete initialization:
        1. Disables ADC if currently enabled
        2. Configures resolution and clock mode (while disabled)
        3. Performs calibration (must be done while disabled)
        4. Enables ADC

        Args:
            resolution_bits: ADC resolution (6, 8, 10, or 12 bits). Default 12.

        This should be called once before using ADC functions.
        """
        if self.verbose:
            print("Initializing ADC...")

        # 1. Disable ADC if currently enabled
        self.adc_disable()

        # 2a. Configure Resolution in CFGR1 (must be done while disabled)
        cfgr1 = self.read_u32(self.ADC_CFGR1)
        cfgr1 &= ~self.ADC_CFGR1_RES_MASK  # Clear resolution bits

        if resolution_bits == 12:
            cfgr1 |= self.ADC_CFGR1_RES_12BIT
        elif resolution_bits == 10:
            cfgr1 |= self.ADC_CFGR1_RES_10BIT
        elif resolution_bits == 8:
            cfgr1 |= self.ADC_CFGR1_RES_8BIT
        elif resolution_bits == 6:
            cfgr1 |= self.ADC_CFGR1_RES_6BIT
        else:
            raise ValueError(f"Invalid resolution: {resolution_bits}. Must be 6, 8, 10, or 12")

        self.write_u32(self.ADC_CFGR1, cfgr1)

        # 2b. Configure Clock Mode in CFGR2 (must be done while disabled)
        # CKMODE bits [31:30] in ADC_CFGR2
        # 00: Asynchronous clock mode (default)
        # 01: Synchronous clock mode (PCLK/2)
        # 10: Synchronous clock mode (PCLK/4)
        # 11: Reserved
        # Default (0) uses asynchronous mode which is typically fine
        cfgr2 = self.read_u32(self.ADC_CFGR2)
        cfgr2 &= ~(0x3 << 30)  # Clear CKMODE bits
        # Leave as 0 (asynchronous) for maximum compatibility
        self.write_u32(self.ADC_CFGR2, cfgr2)

        # 3. Calibrate (must be done while disabled)
        self.adc_calibrate()

        # 4. Enable ADC
        self.adc_enable()

        if self.verbose:
            print(f"ADC initialization complete ({resolution_bits}-bit resolution)")

    def adc_get_resolution_bits(self):
        """Get current ADC resolution in bits

        Returns:
            int: Current resolution (6, 8, 10, or 12 bits)
        """
        cfgr1 = self.read_u32(self.ADC_CFGR1)
        res_bits = (cfgr1 >> 3) & 0b11

        res_map = {
            0b00: 12,
            0b01: 10,
            0b10: 8,
            0b11: 6,
        }
        return res_map[res_bits]

    def adc_get_max_value(self):
        """Get maximum ADC value based on current resolution

        Returns:
            int: Maximum value (63 for 6-bit, 255 for 8-bit, 1023 for 10-bit, 4095 for 12-bit)
        """
        resolution = self.adc_get_resolution_bits()
        return (1 << resolution) - 1

    def adc_select_channel(self, channel):
        """Select ADC channel for conversion

        Args:
            channel: Channel number (0-13) or channel mask (e.g., ADC_CHANNEL_0)
        """
        if isinstance(channel, int) and channel < 16:
            # Convert channel number to bit mask
            channel_mask = (1 << channel)
        else:
            # Use the mask directly
            channel_mask = channel

        self.write_u32(self.ADC_CHSELR, channel_mask)

    def adc_read_channel(self, channel, configure_pin=True):
        """Read a single ADC channel

        This method properly handles channel switching by:
          1. Stopping any ongoing conversion
          2. Ensuring single-conversion mode (not continuous)
          3. Selecting only the requested channel
          4. Starting a fresh conversion
          5. Reading the result

        Args:
            channel: Channel number (0-13)
                    0-7: PA0-PA7
                    8-9: PB0-PB1
                    10: Internal temperature sensor
                    11: Internal voltage reference (VREFINT)
                    12: PA13 (SWDIO)
                    13: PA14 (SWCLK)
            configure_pin: If True, configure corresponding GPIO pin as analog input
                          (only for external channels, ignored for internal channels)

        Returns:
            int: ADC value (0-4095 for 12-bit ADC)
        """
        # Pin mapping for external channels only
        pin_mapping = {
            0: ("A", 0),   # CH0 = PA0
            1: ("A", 1),   # CH1 = PA1
            2: ("A", 2),   # CH2 = PA2
            3: ("A", 3),   # CH3 = PA3
            4: ("A", 4),   # CH4 = PA4
            5: ("A", 5),   # CH5 = PA5
            6: ("A", 6),   # CH6 = PA6
            7: ("A", 7),   # CH7 = PA7
            8: ("B", 0),   # CH8 = PB0
            9: ("B", 1),   # CH9 = PB1
            12: ("A", 13), # CH12 = PA13 (SWDIO)
            13: ("A", 14), # CH13 = PA14 (SWCLK)
        }
        # Internal channels (10, 11) do not require pin configuration

        # Configure pin as analog if requested
        if configure_pin and channel in pin_mapping:
            port, pin = pin_mapping[channel]
            self.gpio_set_mode(port, pin, 3)  # Mode 3 = analog

        # Stop any ongoing conversion and clear all flags
        cr = self.read_u32(self.ADC_CR)
        if cr & self.ADC_CR_ADSTART:
            # Stop the conversion by setting ADSTP
            cr |= self.ADC_CR_ADSTP
            self.write_u32(self.ADC_CR, cr)

            # Wait for ADSTART to clear
            timeout = 100
            for _ in range(timeout):
                cr = self.read_u32(self.ADC_CR)
                if not (cr & self.ADC_CR_ADSTART):
                    break
                time.sleep(0.001)

        # Clear all status flags (only write to defined bits)
        # Bits: EOSMP(1), EOC(2), EOSEQ(3), OVR(4), AWD(7)
        # Do NOT write to reserved bits (0, 5, 6, 8+) as this causes undefined behavior
        clear_mask = self.ADC_ISR_EOSMP | self.ADC_ISR_EOC | self.ADC_ISR_EOSEQ | self.ADC_ISR_OVR | self.ADC_ISR_AWD
        self.write_u32(self.ADC_ISR, clear_mask)

        # Ensure ADC is in single-conversion mode (not continuous)
        cfgr1 = self.read_u32(self.ADC_CFGR1)
        if cfgr1 & (1 << 13):  # CONT bit set (continuous mode)
            cfgr1 &= ~(1 << 13)  # Clear CONT bit
            self.write_u32(self.ADC_CFGR1, cfgr1)

        # Select ONLY the requested channel (clear all others)
        self.adc_select_channel(channel)

        # Start a fresh single conversion
        cr = self.read_u32(self.ADC_CR)
        cr |= self.ADC_CR_ADSTART
        self.write_u32(self.ADC_CR, cr)

        # Wait for conversion to complete (EOC flag)
        timeout = 1000
        for _ in range(timeout):
            isr = self.read_u32(self.ADC_ISR)
            if isr & self.ADC_ISR_EOC:
                # Read data register (this clears EOC on some MCUs)
                # Mask based on current resolution to handle 6/8/10/12-bit modes
                max_value = self.adc_get_max_value()
                value = self.read_u32(self.ADC_DR) & max_value

                # In single-conversion mode, ADSTART clears automatically when conversion completes
                # Do NOT use ADSTP - on PY32F003 it can disable the ADC (clear ADEN)
                # Just wait for ADSTART to clear naturally
                for _ in range(100):
                    cr = self.read_u32(self.ADC_CR)
                    if not (cr & self.ADC_CR_ADSTART):
                        break
                    time.sleep(0.001)

                # Clear EOC and any other flags (only defined bits)
                clear_mask = self.ADC_ISR_EOSMP | self.ADC_ISR_EOC | self.ADC_ISR_EOSEQ | self.ADC_ISR_OVR | self.ADC_ISR_AWD
                self.write_u32(self.ADC_ISR, clear_mask)

                return value
            time.sleep(0.001)

        raise RuntimeError("ADC conversion timeout")

    def adc_read_voltage(self, channel, vref=3.3):
        """Read ADC channel and convert to voltage

        Args:
            channel: Channel number (0-13)
            vref: Reference voltage in volts (default 3.3V)

        Returns:
            float: Voltage in volts
        """
        raw_value = self.adc_read_channel(channel)
        max_value = self.adc_get_max_value()
        voltage = (raw_value / float(max_value)) * vref
        return voltage

    # ========================================================================
    # Dynamic Pin Access
    # ========================================================================

    # Pin names this class resolves dynamically: PA0-PA15, PB0-PB15, PF0-PF3.
    _PIN_RE = re.compile(r"^P([ABF])(\d+)$")

    def __getattr__(self, name):
        """Resolve a GPIO pin name (e.g. PA0, PB5, PF2) to a Pin object.

        __getattr__ is only consulted for names normal lookup did not find, so
        this must not interfere with regular/internal attribute access. We
        explicitly bail on dunder and private (_-prefixed) names first: that way
        a lookup for an internal attribute that does not exist yet -- e.g.
        self.rsp before __init__ has set it -- raises a clean AttributeError for
        the real name instead of being routed through the pin matcher (which
        could not match it anyway). Enables: mcu.PA0.high(), mcu.PB5.toggle().
        """
        if name.startswith("_"):
            raise AttributeError(
                f"'{type(self).__name__}' object has no attribute '{name}'")

        match = self._PIN_RE.match(name)
        if match:
            port, pin_str = match.groups()
            pin = int(pin_str)
            if port in ("A", "B") and 0 <= pin <= 15:
                return Pin(self, port, pin)
            if port == "F" and 0 <= pin <= 3:
                return Pin(self, port, pin)

        # Not a pin - raise normal AttributeError
        raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")


# ========================================================================
# Automatic Cleanup on Interpreter Exit
# ========================================================================

def _cleanup_all_connections():
    """Cleanup handler called when Python interpreter exits.

    This ensures all active debug connections are properly closed,
    preventing devices from being left in a halted state.
    """
    for mcu in list(_active_connections):
        try:
            if not mcu._closed:
                mcu.close()
        except Exception:
            pass  # Silently ignore errors during shutdown


# Register cleanup handler to run on interpreter exit
atexit.register(_cleanup_all_connections)


# Convenience alias
PY32F030 = PY32F003


if __name__ == "__main__":
    # Example usage
    print("PY32F003 Interactive Debugger Class")
    print("="*60)
    print("\nExample usage:")
    print()
    print("from utils.pyrsp_py32f003 import PY32F003")
    print()
    print("# Serial connection (auto-detect):")
    print("with PY32F003() as mcu:")
    print("    # CPU control")
    print("    mcu.halt()")
    print("    pc = mcu.read_pc()")
    print("    print(f'PC: 0x{pc:08X}')")
    print()
    print("    # GPIO control")
    print("    mcu.gpio_set_output('A', 1)")
    print("    mcu.gpio_set_high('A', 1)")
    print()
    print("    # Memory access")
    print("    value = mcu.read_u32(mcu.GPIOA_ODR)")
    print(f"    print(f'GPIOA_ODR: 0x{{value:04X}}')")
    print()
    print("    # Register access")
    print("    mcu.dump_registers()  # Show all registers")
    print("    lr = mcu.read_register('lr')  # Read link register")
    print()
    print("# TCP connection:")
    print("with PY32F003(device='localhost:2331') as mcu:")
    print("    mcu.halt()")
    print("    value = mcu.read_u32(mcu.GPIOA_ODR)")
    print()
    print("="*60)
