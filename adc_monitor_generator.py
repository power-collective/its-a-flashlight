#!/usr/bin/env python3
"""
ADC Monitor Code Generator for PY32F030

Generates ARM Thumb shellcode that:
1. Initializes ADC in continuous multi-channel scan mode
2. DMA transfers ADC results into a 128-sample ring buffer (256 bytes RAM)
3. TIM3 ISR (10Hz) reads DMA position for GPIO range output
4. Supports internal VREFINT (CH11) for VCC derivation
5. Sleeps CPU with WFI between TIM3 interrupts for power efficiency

Default channels: CH2 (switch), CH8 (output 1), CH9 (output 2), CH11 (VREFINT)

Default ranges (12-bit ADC, 0-4095):
  HIGH: 3500-4095  (near VBUS / full scale)
  MID:  350-500    (1:10 divider range)
  LOW:  0-100      (near ground, optional GPIO)

Usage:
    from adc_monitor_generator import generate_adc_monitor_shellcode, inject_and_run

    shellcode = generate_adc_monitor_shellcode()

    from py32tools.pyrsp_py32f003 import PY32F003
    with PY32F003() as mcu:
        inject_and_run(mcu, shellcode)
"""

import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import List, Optional, Tuple

# Import PY32F003 class for hardware constants and utilities
from py32tools.pyrsp_py32f003 import PY32F003

CONFIGS_DIR = Path(__file__).parent / "configs"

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
    # 11: Temperature sensor (internal, needs TSEN in ADC_CCR)
    # 12: VREFINT 1.2V (internal, needs VREFEN in ADC_CCR)
}

# Internal channels (no GPIO pin needed)
INTERNAL_CHANNELS = {
    11: 'TEMPSENSOR',  # Internal temperature sensor (ADC_CCR_TSEN)
    12: 'VREFINT',     # Internal 1.2V voltage reference (ADC_CCR_VREFEN)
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


def channel_name(ch: int) -> str:
    """Human-readable name for an ADC channel."""
    if ch in ADC_CHANNEL_MAP:
        port, pin = ADC_CHANNEL_MAP[ch]
        return f"CH{ch} (P{port}{pin})"
    if ch in INTERNAL_CHANNELS:
        return f"CH{ch} ({INTERNAL_CHANNELS[ch]})"
    return f"CH{ch}"


# =============================================================================
# C Code Generator
# =============================================================================

def generate_adc_pin_config_code(channels: List[int]) -> str:
    """Generate C code to configure external ADC pins as analog mode."""
    lines = []
    # Collect external pins grouped by port for efficiency
    ports_needed = set()
    pins_by_port = {}
    for ch in channels:
        if ch in ADC_CHANNEL_MAP:
            port, pin = ADC_CHANNEL_MAP[ch]
            ports_needed.add(port)
            pins_by_port.setdefault(port, []).append(pin)

    if not ports_needed:
        return "// No external ADC pins to configure"

    # Enable GPIO clocks
    clock_bits = ' | '.join(f'(1U << {ord(p) - ord("A")})' for p in sorted(ports_needed))
    lines.append(f"    RCC->IOPENR |= {clock_bits};")
    lines.append("    for (volatile int _i = 0; _i < 1000; _i++);")

    # Configure pins as analog (MODER = 11)
    gpio_names = {'A': 'GPIOA', 'B': 'GPIOB', 'F': 'GPIOF'}
    for port in sorted(pins_by_port.keys()):
        gpio_name = gpio_names[port]
        lines.append(f"    {{")
        lines.append(f"        uint32_t moder_val = {gpio_name}->MODER;")
        for pin in pins_by_port[port]:
            lines.append(f"        moder_val |= (3U << ({pin} * 2));  // P{port}{pin} analog")
        lines.append(f"        {gpio_name}->MODER = moder_val;")
        lines.append(f"    }}")

    return '\n'.join(lines)


def generate_indicator_lut(arr: int, num_entries: int, brightness_divisor: int = 10,
                           gamma: float = 2.2) -> List[int]:
    """Generate a gamma-corrected triangle wave LUT scaled to ARR / brightness_divisor.

    Linear triangle ramp is passed through gamma correction (x^gamma) so that
    perceived brightness fades linearly despite logarithmic human vision.
    Ported from rtc-switch-monitor.
    """
    peak = arr // brightness_divisor
    half = num_entries // 2
    lut = []
    for i in range(num_entries):
        if half <= 1:
            lut.append(0)
            continue
        if i < half:
            t = i / (half - 1)
        else:
            t = (half - 1 - (i - half)) / (half - 1)
        corrected = t ** gamma
        lut.append(int(corrected * peak + 0.5))
    return lut


# TIM1 channel / AF mapping for indicator-capable pins on PY32F030.
# These are the same two pins used for the PWM range output, so the indicator
# must take whichever channel the range output does not (range output is CH2).
# EXTICR port-selector values (2-bit field: 0=A, 1=B, 2=F).
# NB: distinct from the IOPENR clock-enable bit, which is ord(port)-ord('A')
# (A=0, B=1, F=5).
EXTICR_PORT_SEL = {'A': 0, 'B': 1, 'F': 2}

INDICATOR_PIN_MAP = {
    ('B', 3):  {'channel': 2, 'af': 1},   # PB3 = TIM1_CH2, AF1
    ('A', 11): {'channel': 4, 'af': 2},   # PA11 = TIM1_CH4, AF2
}


def generate_config_header(channels: List[int],
                           range_channel: int,
                           output_high_port: str, output_high_pin: int, output_high_active: int,
                           output_mid_port: str, output_mid_pin: int, output_mid_active: int,
                           output_low_port: Optional[str], output_low_pin: Optional[int],
                           output_low_active: int,
                           high_range: Tuple[int, int],
                           mid_range: Tuple[int, int],
                           low_range: Tuple[int, int],
                           sysclk_hz: int,
                           deep_sleep_timeout_hours: float = 0,
                           deep_sleep_battery_mv: int = 0,
                           wake_pin: int = 2,
                           wake_port: str = 'A',
                           pwm_mode: bool = False,
                           pwm_duty_high: float = 80.0,
                           pwm_duty_mid: float = 10.0,
                           indicator_port: Optional[str] = None,
                           indicator_pin: Optional[int] = None,
                           indicator_active_low: int = 1,
                           indicator_speed: float = 0.1,
                           indicator_warning_mv: int = 0,
                           indicator_low_mv: int = 0,
                           indicator_skip_warning: int = 4,
                           indicator_skip_low: int = 8,
                           charger_wake_pins=None) -> str:
    """Generate shellcode_config.h with all build-specific defines."""

    has_low = output_low_port is not None

    # Build CHSELR bitmask
    chselr_mask = 0
    for ch in channels:
        chselr_mask |= (1 << ch)

    # Channels are scanned in ascending order by hardware
    sorted_channels = sorted(channels)
    num_channels = len(sorted_channels)

    # Find the index of the range-check channel within the sorted scan order
    range_ch_index = sorted_channels.index(range_channel)

    # Check for internal channels
    uses_vrefint = 12 in channels      # CH12 = VREFINT, needs ADC_CCR_VREFEN
    uses_tempsensor = 11 in channels   # CH11 = temp sensor, needs ADC_CCR_TSEN

    # Generate pin configuration C code
    pin_config_code = generate_adc_pin_config_code(channels)

    gpio_names = {'A': 'GPIOA', 'B': 'GPIOB', 'F': 'GPIOF'}

    lines = [
        "/* shellcode_config.h - Generated by adc_monitor_generator.py */",
        "#ifndef SHELLCODE_CONFIG_H",
        "#define SHELLCODE_CONFIG_H",
        "",
        "// ADC multi-channel scan configuration",
        f"#define ADC_CHSELR_MASK     0x{chselr_mask:04X}U",
        f"#define ADC_NUM_CHANNELS    {num_channels}",
        f"#define ADC_RANGE_CH_INDEX  {range_ch_index}",
        "",
        "// Internal channel enables",
        f"#define ADC_USES_VREFINT    {'1' if uses_vrefint else '0'}",
        f"#define ADC_USES_TEMPSENSOR {'1' if uses_tempsensor else '0'}",
        "",
        "// Output GPIOs",
        f"#define OUTPUT_HIGH_GPIO_BASE   {gpio_names[output_high_port]}_BASE",
        f"#define OUTPUT_HIGH_PIN         {output_high_pin}",
        f"#define OUTPUT_HIGH_CLOCK_BIT   {ord(output_high_port) - ord('A')}",
        f"#define OUTPUT_HIGH_ACTIVE      {output_high_active}",
        "",
        f"#define OUTPUT_MID_GPIO_BASE    {gpio_names[output_mid_port]}_BASE",
        f"#define OUTPUT_MID_PIN          {output_mid_pin}",
        f"#define OUTPUT_MID_CLOCK_BIT    {ord(output_mid_port) - ord('A')}",
        f"#define OUTPUT_MID_ACTIVE       {output_mid_active}",
        "",
        f"#define HAS_LOW_RANGE_GPIO      {'1' if has_low else '0'}",
    ]

    if has_low:
        lines += [
            f"#define OUTPUT_LOW_GPIO_BASE    {gpio_names[output_low_port]}_BASE",
            f"#define OUTPUT_LOW_PIN          {output_low_pin}",
            f"#define OUTPUT_LOW_CLOCK_BIT    {ord(output_low_port) - ord('A')}",
        ]
    else:
        lines += [
            f"#define OUTPUT_LOW_GPIO_BASE    GPIOA_BASE",
            f"#define OUTPUT_LOW_PIN          0",
            f"#define OUTPUT_LOW_CLOCK_BIT    0",
        ]
    lines += [
        f"#define OUTPUT_LOW_ACTIVE       {output_low_active}",
        "",
        "// Range thresholds (12-bit ADC: 0-4095)",
        f"#define HIGH_RANGE_MIN      {high_range[0]}",
        f"#define HIGH_RANGE_MAX      {high_range[1]}",
        f"#define MID_RANGE_MIN       {mid_range[0]}",
        f"#define MID_RANGE_MAX       {mid_range[1]}",
        f"#define LOW_RANGE_MIN       {low_range[0]}",
        f"#define LOW_RANGE_MAX       {low_range[1]}",
        "",
        "// Timing",
        f"#define SYSCLK_HZ           {sysclk_hz}",
        "",
        "// PWM mode (TIM1 CH2 on PB3, CH4 on PA11)",
        f"#define PWM_MODE            {'1' if pwm_mode else '0'}",
    ]

    if pwm_mode:
        # 24MHz / (PSC+1) / (ARR+1) = PWM frequency
        # PSC=23 -> 1MHz tick, ARR=999 -> 1kHz PWM (1ms period)
        pwm_psc = 23
        pwm_arr = 999
        # Duty cycles are configurable (percent of period). CCR = duty% * (ARR+1),
        # so they stay correct if ARR changes. Outputs are inverted-polarity pFET
        # gates, so higher duty = more conduction. Defaults raised to 80%/10%
        # after current-limiting resistors were added to the load.
        steps = pwm_arr + 1
        pwm_ccr_high = round(pwm_duty_high / 100.0 * steps)
        pwm_ccr_mid = round(pwm_duty_mid / 100.0 * steps)
        lines += [
            f"#define PWM_PSC             {pwm_psc}U    // 24MHz / 24 = 1MHz tick",
            f"#define PWM_ARR             {pwm_arr}U    // 1MHz / 1000 = 1kHz PWM",
            f"#define PWM_CCR_HIGH        {pwm_ccr_high}U   // {pwm_duty_high:g}% duty (switch HIGH)",
            f"#define PWM_CCR_MID         {pwm_ccr_mid}U    // {pwm_duty_mid:g}% duty (switch MID)",
            f"#define PWM_CCR_OFF         0U      // 0% duty (switch OFF)",
            "",
            "// PWM frequency adjustment notes:",
            "//   f_PWM = SYSCLK_HZ / (PWM_PSC + 1) / (PWM_ARR + 1)",
            "//   1kHz (default):  PSC=23, ARR=999  -> 1000 duty steps, 1ms period",
            "//   10kHz:           PSC=23, ARR=99   -> 100 duty steps, 100us period",
            "//   40kHz:           PSC=0,  ARR=599  -> 600 duty steps, 25us period",
            "//   100Hz:           PSC=23, ARR=9999 -> 10000 duty steps, 10ms period",
            "//   Higher freq = less audible whine but shorter gate on-time.",
            "//   On-time = period * duty. Ensure it exceeds the gate RC time",
            "//   constant (typ. ~1us for small SOT23 pFETs).",
            "//   CCR is derived as duty% * (ARR+1); set duty via the generator's",
            "//   --pwm-duty-high / --pwm-duty-mid flags.",
            "",
            "// Strobe mode: a LOW->MID->LOW->MID gesture (switch off/on twice)",
            "// within STROBE_GESTURE_WINDOW_TICKS toggles a 12Hz/50% strobe on the",
            "// range-output channel (TIM1 CH2/PB3). While strobing, TIM1 is retuned",
            "// from 1kHz to 12Hz and normal range output is suspended; the same",
            "// gesture toggles it back off. f = 24MHz/(STROBE_PSC+1)/(STROBE_ARR+1).",
            f"#define STROBE_MODE                  1",
            f"#define STROBE_PSC                   2399U  // 24MHz / 2400 = 10kHz tick",
            f"#define STROBE_ARR                   832U   // 10kHz / 833 = 12.005Hz",
            f"#define STROBE_CCR                   416U   // 50% duty ((ARR+1)/2)",
            f"#define STROBE_GESTURE_WINDOW_TICKS  30U    // 3.0s at 10Hz TIM3",
            "",
        ]
    else:
        lines.append("")

    # Deep sleep configuration
    # TIM3 runs at 10Hz, so ticks = hours * 3600 * 10
    timeout_ticks = int(deep_sleep_timeout_hours * 3600 * 10) if deep_sleep_timeout_hours > 0 else 0
    vrefint_threshold = int(4914000 / deep_sleep_battery_mv) if deep_sleep_battery_mv > 0 else 0

    lines += [
        "// Deep sleep configuration",
        f"#define DEEP_SLEEP_TIMEOUT_TICKS  {timeout_ticks}U"
            + (f"  // {deep_sleep_timeout_hours}h at 10Hz" if timeout_ticks else "  // disabled"),
        f"#define DEEP_SLEEP_BATTERY_MV     {deep_sleep_battery_mv}"
            + (f"  // {deep_sleep_battery_mv}mV threshold" if deep_sleep_battery_mv else "  // disabled"),
        f"#define DEEP_SLEEP_VREFINT_THRESHOLD {vrefint_threshold}"
            + (f"  // VREFINT raw > {vrefint_threshold} means VCC < {deep_sleep_battery_mv}mV"
               if vrefint_threshold else ""),
        f"#define WAKE_PIN_NUM        {wake_pin}  // P{wake_port}{wake_pin}",
        f"#define WAKE_PIN_GPIO_BASE  GPIO{wake_port}_BASE  // Port {wake_port}",
        f"#define WAKE_PIN_PORT_NUM   {EXTICR_PORT_SEL[wake_port]}  // EXTICR port selector: 0=A, 1=B, 2=F",
        "",
    ]

    # Charger ~CHG wake pins (open-drain, ext pull-up, low while charging).
    # Falling-edge EXTI on these wakes the board when bus power is attached.
    if charger_wake_pins:
        if len(charger_wake_pins) != 2:
            raise ValueError("charger_wake_pins needs exactly 2 pins (e.g. PF0,PB5)")
        lines.append("// Charger ~CHG wake pins (falling-edge EXTI, wake on bus power attach)")
        lines.append("#define HAS_CHG_WAKE          1")
        for tag, pin_str in zip(("A", "B"), charger_wake_pins):
            port, num = parse_pin_spec(pin_str)
            lines += [
                f"#define CHG_WAKE_{tag}_PIN_NUM    {num}  // P{port}{num}",
                f"#define CHG_WAKE_{tag}_GPIO_BASE  GPIO{port}_BASE",
                f"#define CHG_WAKE_{tag}_EXTICR_VAL {EXTICR_PORT_SEL[port]}",
                f"#define CHG_WAKE_{tag}_CLOCK_BIT  {ord(port) - ord('A')}",
            ]
        lines.append("")
    else:
        lines += ["#define HAS_CHG_WAKE          0", ""]

    # Indicator LED configuration (ported from rtc-switch-monitor).
    # Drives the unused TIM1 channel (range output uses CH2/PB3) as a
    # gamma-corrected breathing "finder"/heartbeat LED. Breathes faster as the
    # battery drains; goes solid before deep sleep.
    has_indicator = indicator_port is not None
    lines += [
        "// Indicator LED configuration",
        f"#define HAS_INDICATOR       {'1' if has_indicator else '0'}",
    ]

    if has_indicator:
        ind_info = INDICATOR_PIN_MAP[(indicator_port, indicator_pin)]
        ind_channel = ind_info['channel']
        ind_af = ind_info['af']

        # Share the PWM timebase with the range output (1kHz: PSC=23, ARR=999)
        pwm_psc = 23
        pwm_arr = 999

        # Triangle LUT with gamma correction, 10x dimmed
        ind_brightness_div = 1
        ind_max_duty = pwm_arr // ind_brightness_div
        ind_lut_size = 60
        ind_lut = generate_indicator_lut(pwm_arr, ind_lut_size, ind_brightness_div)

        # Prescale: at 10Hz ISR, advance LUT index every N ticks.
        # period = lut_size * prescale / 10Hz = 1/speed
        tim3_hz = 10
        ind_prescale = max(1, round(1.0 / (indicator_speed * ind_lut_size) * tim3_hz))
        ind_period_s = ind_lut_size * ind_prescale / tim3_hz

        # Battery-rate breathing thresholds (faster breath as VCC drops).
        # VREFINT raw > threshold means VCC < target_mv.
        warning_vrefint = int(4914000 / indicator_warning_mv) if indicator_warning_mv > 0 else 0
        low_vrefint = int(4914000 / indicator_low_mv) if indicator_low_mv > 0 else 0

        lines += [
            f"#define INDICATOR_PIN_NUM       {indicator_pin}  // P{indicator_port}{indicator_pin}",
            f"#define INDICATOR_GPIO_BASE     GPIO{indicator_port}_BASE",
            f"#define INDICATOR_PIN_CLOCK_BIT {ord(indicator_port) - ord('A')}",
            f"#define INDICATOR_ACTIVE_LOW    {indicator_active_low}",
            f"#define INDICATOR_TIM1_CHANNEL  {ind_channel}",
            f"#define INDICATOR_AF_NUM        {ind_af}",
            f"#define INDICATOR_PWM_PSC       {pwm_psc}U    // 24MHz / 24 = 1MHz tick",
            f"#define INDICATOR_PWM_ARR       {pwm_arr}U    // 1MHz / 1000 = 1kHz PWM",
            f"#define INDICATOR_MAX_DUTY      {ind_max_duty}U    // peak brightness (ARR/{ind_brightness_div})",
            f"#define INDICATOR_LUT_SIZE      {ind_lut_size}",
            f"#define INDICATOR_PRESCALE      {ind_prescale}U    // LUT advance every {ind_prescale} ticks ({ind_period_s:.1f}s cycle)",
            f"#define INDICATOR_WARNING_VREFINT_THRESHOLD {warning_vrefint}"
                + (f"  // VREFINT > {warning_vrefint} means VCC < {indicator_warning_mv}mV -> 2x breath"
                   if warning_vrefint else "  // disabled"),
            f"#define INDICATOR_LOW_VREFINT_THRESHOLD     {low_vrefint}"
                + (f"  // VREFINT > {low_vrefint} means VCC < {indicator_low_mv}mV -> 4x breath"
                   if low_vrefint else "  // disabled"),
            f"#define INDICATOR_SKIP_WARNING  {indicator_skip_warning}U  // LUT idx/tick at warning ({indicator_skip_warning}x rate)",
            f"#define INDICATOR_SKIP_LOW      {indicator_skip_low}U  // LUT idx/tick at low battery ({indicator_skip_low}x rate)",
            "",
            f"// Gamma-corrected triangle wave LUT ({indicator_speed}Hz, {ind_period_s:.1f}s period, prescale={ind_prescale})",
            "static const uint16_t indicator_lut[INDICATOR_LUT_SIZE] = {",
        ]
        for row_start in range(0, ind_lut_size, 10):
            row = ind_lut[row_start:row_start + 10]
            lines.append("    " + ", ".join(f"{v:4d}" for v in row) + ",")
        lines += [
            "};",
        ]

    lines += [
        "",
        "// ADC pin configuration (generated)",
        "static inline void adc_configure_pins(void) {",
    ]

    # Indent the pin config code body
    for line in pin_config_code.split('\n'):
        lines.append(line)

    lines += [
        "}",
        "",
        "#endif /* SHELLCODE_CONFIG_H */",
        "",
    ]

    return '\n'.join(lines)


# =============================================================================
# Linker Script Generator
# =============================================================================

def generate_linker_script(ram_address: int = 0x20000A00) -> str:
    return f"""
/* Linker script for ADC monitor shellcode */

MEMORY
{{
    /* Image (text+data+bss) lives here; the stack grows down from 0x20002000.
       3.5K ends at 0x20001800, leaving ~2K of stack headroom for this
       ISR + main-loop firmware (no deep recursion). Bumped from 3K to fit
       strobe mode. */
    RAM (rwx) : ORIGIN = 0x{ram_address:08X}, LENGTH = 3584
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

def compile_shellcode(config_header: str, linker_script: str,
                      output_path: Optional[Path] = None) -> bytes:
    """Compile shellcode template with generated config header."""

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
        cfg_file = tmpdir_path / "shellcode_config.h"
        ld_file = tmpdir_path / "shellcode.ld"
        elf_file = tmpdir_path / "shellcode.elf"
        bin_file = tmpdir_path / "shellcode.bin"

        # Copy source files, write generated config header
        import shutil
        src_dir = Path(__file__).parent
        shutil.copy(src_dir / "shellcode_template.c", c_file)
        shutil.copy(src_dir / "shellcode_template.h", tmpdir_path / "shellcode_template.h")
        shutil.copy(src_dir / "py32f0xx.h", tmpdir_path / "py32f0xx.h")
        cfg_file.write_text(config_header)
        ld_file.write_text(linker_script)

        compile_cmd = [
            'arm-none-eabi-gcc',
            '-mcpu=cortex-m0plus',
            '-mthumb',
            '-O2',
            '-g',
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
            shutil.copy(c_file, output_path / "shellcode.c")
            shutil.copy(cfg_file, output_path / "shellcode_config.h")
            shutil.copy(tmpdir_path / "shellcode_template.h", output_path / "shellcode_template.h")
            shutil.copy(tmpdir_path / "py32f0xx.h", output_path / "py32f0xx.h")
            (output_path / "shellcode.ld").write_text(linker_script)

            print(f"  Saved to: {output_path}")

        return shellcode


# =============================================================================
# Main Generator Function
# =============================================================================

def generate_adc_monitor_shellcode(adc_channels: Optional[List[int]] = None,
                                    range_channel: int = 2,
                                    output_high_pin: str = "PA11",
                                    output_mid_pin: str = "PB3",
                                    output_low_pin: Optional[str] = "PA15",
                                    high_range: Tuple[int, int] = (3500, 4095),
                                    mid_range: Tuple[int, int] = (350, 500),
                                    low_range: Tuple[int, int] = (0, 100),
                                    output_high_active: int = 0,
                                    output_mid_active: int = 0,
                                    output_low_active: int = 0,
                                    ram_address: int = 0x20000A00,
                                    sysclk_hz: int = DEFAULT_SYSCLK_HZ,
                                    save_output: Optional[str] = None,
                                    deep_sleep_timeout_hours: float = 0,
                                    deep_sleep_battery_mv: int = 0,
                                    pwm_mode: bool = False,
                                    pwm_duty_high: float = 80.0,
                                    pwm_duty_mid: float = 10.0,
                                    indicator_pin: Optional[str] = None,
                                    indicator_active_low: bool = True,
                                    indicator_speed: float = 0.1,
                                    indicator_warning_mv: int = 0,
                                    indicator_low_mv: int = 0,
                                    indicator_skip_warning: int = 4,
                                    indicator_skip_low: int = 8,
                                    charger_wake_pins=None) -> bytes:
    """
    Generate ADC monitor shellcode with multi-channel scan and ring buffer.

    Args:
        adc_channels: List of ADC channel numbers to scan.
            External: 0-9 (GPIO pins), Internal: 11 (VREFINT).
            Default: [2, 8, 9, 12] (switch + outputs + vref)
        range_channel: Which channel to use for GPIO range comparison (default: 2)
        output_high_pin: GPIO for HIGH_RANGE indicator (e.g., "PA11")
        output_mid_pin: GPIO for MID_RANGE indicator (e.g., "PB3")
        output_low_pin: GPIO for LOW_RANGE indicator (e.g., "PA15"), None to disable
        high_range: (min, max) ADC values for HIGH range
        mid_range: (min, max) ADC values for MID range
        low_range: (min, max) ADC values for LOW range
        output_high_active: 1 = active high, 0 = active low for HIGH_RANGE pin
        output_mid_active: 1 = active high, 0 = active low for MID_RANGE pin
        output_low_active: 1 = active high, 0 = active low for LOW_RANGE pin
        ram_address: Target RAM address
        sysclk_hz: System clock in Hz
        save_output: Optional directory to save build artifacts
        deep_sleep_timeout_hours: Hours before entering deep sleep (0 = disabled)
        deep_sleep_battery_mv: Battery voltage threshold in mV (0 = disabled)
        indicator_pin: GPIO for the breathing indicator LED PWM ("PA11" or "PB3").
            Must be the TIM1 channel NOT used by the range output (CH2/PB3).
            Requires --pwm-mode. None to disable.
        indicator_active_low: True = PWM drives a pFET gate (inverted polarity)
        indicator_speed: Base breathing frequency in Hz (default 0.1 = 10s cycle)
        indicator_warning_mv: VCC below this -> breathe 2x faster (0 = disabled)
        indicator_low_mv: VCC below this -> breathe 4x faster (0 = disabled)

    Returns:
        Shellcode as bytes
    """

    if adc_channels is None:
        adc_channels = [2, 8, 9, 12]  # Default: switch, output1, output2, VREFINT

    # Validate channels
    for ch in adc_channels:
        if ch not in ADC_CHANNEL_MAP and ch not in INTERNAL_CHANNELS:
            raise ValueError(
                f"ADC channel {ch} is not supported. "
                f"External: 0-9, Internal: {list(INTERNAL_CHANNELS.keys())}"
            )

    if range_channel not in adc_channels:
        raise ValueError(
            f"Range channel {range_channel} must be in the channel list {adc_channels}"
        )

    # Parse output pin specs
    oh_port, oh_pin = parse_pin_spec(output_high_pin)
    om_port, om_pin = parse_pin_spec(output_mid_pin)

    ol_port = ol_pin = None
    if output_low_pin is not None:
        ol_port, ol_pin = parse_pin_spec(output_low_pin)

    oh_name = f"P{oh_port}{oh_pin}"
    om_name = f"P{om_port}{om_pin}"
    ol_name = f"P{ol_port}{ol_pin}" if ol_port else "None"

    # Parse and validate the indicator pin.
    ind_port = ind_pin = None
    if indicator_pin is not None:
        if not pwm_mode:
            raise ValueError(
                "Indicator LED requires --pwm-mode (it shares the TIM1 timer "
                "with the range output)"
            )
        ind_port, ind_pin = parse_pin_spec(indicator_pin)
        if (ind_port, ind_pin) not in INDICATOR_PIN_MAP:
            supported = ', '.join(f"P{p}{n}" for (p, n) in INDICATOR_PIN_MAP)
            raise ValueError(
                f"Indicator pin P{ind_port}{ind_pin} is not supported for TIM1 PWM. "
                f"Supported: {supported}"
            )
        # The range output is driven on TIM1 CH2 (PB3); the indicator must take
        # the other channel so the two never fight over a CCR.
        if INDICATOR_PIN_MAP[(ind_port, ind_pin)]['channel'] == 2:
            raise ValueError(
                f"Indicator pin P{ind_port}{ind_pin} (TIM1_CH2) collides with the "
                f"PWM range output on PB3. Use PA11 (TIM1_CH4) for the indicator."
            )
        if indicator_low_mv and 12 not in adc_channels:
            raise ValueError(
                "Indicator battery-rate breathing requires VREFINT (CH12) in the "
                "channel list"
            )

    sorted_channels = sorted(adc_channels)

    print("\n" + "=" * 70)
    print("ADC Monitor Shellcode Generator (Multi-Channel Ring Buffer)")
    print("=" * 70)
    print()
    print(f"Configuration:")
    print(f"  ADC channels: {', '.join(channel_name(ch) for ch in sorted_channels)}")
    print(f"  Range-check channel: {channel_name(range_channel)}")
    print(f"  Ring buffer: 128 samples x 16-bit = 256 bytes")
    print(f"  ADC mode: continuous scan (~10KHz per channel with {len(adc_channels)} channels)")
    print(f"  GPIO update rate: 10 Hz (TIM3 100ms period)")
    print(f"  HIGH_RANGE output: {oh_name} (active {'high' if output_high_active else 'low'})")
    print(f"  MID_RANGE output:  {om_name} (active {'high' if output_mid_active else 'low'})")
    print(f"  LOW_RANGE output:  {ol_name}{' (active ' + ('high' if output_low_active else 'low') + ')' if ol_port else ''}")
    print(f"  RAM address: 0x{ram_address:08X}")
    print(f"  System clock: {sysclk_hz / 1e6:.1f} MHz")
    if 12 in adc_channels:
        print(f"  VREFINT enabled: VCC can be derived from CH12 readings")
    if deep_sleep_timeout_hours > 0 or deep_sleep_battery_mv > 0:
        print()
        print(f"Deep Sleep:")
        if deep_sleep_timeout_hours > 0:
            ticks = int(deep_sleep_timeout_hours * 3600 * 10)
            print(f"  Timeout: {deep_sleep_timeout_hours}h ({ticks} TIM3 ticks)")
        else:
            print(f"  Timeout: disabled")
        if deep_sleep_battery_mv > 0:
            vref_thresh = int(4914000 / deep_sleep_battery_mv)
            print(f"  Battery: {deep_sleep_battery_mv}mV (VREFINT > {vref_thresh})")
        else:
            print(f"  Battery: disabled")
        wp, wn = ADC_CHANNEL_MAP[range_channel]
        print(f"  Wake pin: P{wp}{wn} (rising edge, pull-down)")
    if pwm_mode:
        print()
        print(f"PWM Mode:")
        print(f"  TIM1 CH2 (PB3, AF1) — heater output, inverted polarity")
        print(f"  TIM1 CH4 (PA11, AF2) — held at 0% duty (inactive)")
        print(f"  Frequency: 1kHz (PSC=23, ARR=999, 1ms period)")
        print(f"  Duty mapping:")
        print(f"    Switch OFF  (ADC {low_range[0]}-{low_range[1]}) -> 0% (CCR2=0)")
        print(f"    Switch MID  (ADC {mid_range[0]}-{mid_range[1]}) -> 5% (CCR2=50, 50us on)")
        print(f"    Switch HIGH (ADC {high_range[0]}-{high_range[1]}) -> 50% (CCR2=500, 500us on)")
    if indicator_pin is not None:
        ind_ch = INDICATOR_PIN_MAP[(ind_port, ind_pin)]['channel']
        print()
        print(f"Indicator LED:")
        print(f"  Pin: P{ind_port}{ind_pin} (TIM1_CH{ind_ch})")
        print(f"  Polarity: {'inverted (active-low/pFET)' if indicator_active_low else 'normal (active-high)'}")
        print(f"  Base breathe: {indicator_speed}Hz heartbeat (finder when switch OFF/LOW)")
        if indicator_warning_mv:
            print(f"  Warning: VCC < {indicator_warning_mv}mV -> {indicator_skip_warning}x breathe rate")
        if indicator_low_mv:
            print(f"  Low:     VCC < {indicator_low_mv}mV -> {indicator_skip_low}x breathe rate")
        print(f"  Deep sleep: solid on (static GPIO)")
    print()
    print(f"Ranges (12-bit ADC, 0-4095):")
    print(f"  HIGH: {high_range[0]}-{high_range[1]}")
    print(f"  MID:  {mid_range[0]}-{mid_range[1]}")
    print(f"  LOW:  {low_range[0]}-{low_range[1]}")
    print()

    # Validate: battery threshold requires VREFINT in scan group
    if deep_sleep_battery_mv > 0 and 12 not in adc_channels:
        raise ValueError(
            "Deep sleep battery threshold requires VREFINT (CH12) in channel list"
        )

    # Derive wake pin from range-check ADC channel
    if range_channel in ADC_CHANNEL_MAP:
        wake_port, wake_pin = ADC_CHANNEL_MAP[range_channel]
    else:
        raise ValueError(
            f"Range channel {range_channel} is an internal channel and cannot "
            f"be used as a wake pin"
        )

    # Generate config header
    print("Generating config header...")
    config_header = generate_config_header(
        adc_channels, range_channel,
        oh_port, oh_pin, output_high_active,
        om_port, om_pin, output_mid_active,
        ol_port, ol_pin, output_low_active,
        high_range, mid_range, low_range,
        sysclk_hz,
        deep_sleep_timeout_hours=deep_sleep_timeout_hours,
        deep_sleep_battery_mv=deep_sleep_battery_mv,
        wake_pin=wake_pin,
        wake_port=wake_port,
        pwm_mode=pwm_mode,
        pwm_duty_high=pwm_duty_high,
        pwm_duty_mid=pwm_duty_mid,
        indicator_port=ind_port,
        indicator_pin=ind_pin,
        indicator_active_low=1 if indicator_active_low else 0,
        indicator_speed=indicator_speed,
        indicator_warning_mv=indicator_warning_mv,
        indicator_low_mv=indicator_low_mv,
        indicator_skip_warning=indicator_skip_warning,
        indicator_skip_low=indicator_skip_low,
        charger_wake_pins=charger_wake_pins,
    )
    print("  Config header generated")
    print()

    # Generate linker script
    print("Generating linker script...")
    linker_script = generate_linker_script(ram_address)
    print("  Linker script generated")
    print()

    # Compile
    shellcode = compile_shellcode(config_header, linker_script, save_output)

    print()
    print("=" * 70)
    print("Shellcode Ready!")
    print("=" * 70)
    print()
    print(f"Size: {len(shellcode)} bytes")
    print(f"Target: 0x{ram_address:08X}")
    print()
    num_ch = len(sorted_channels)
    print(f"Scan group ({num_ch} channels, ascending order):")
    for i, ch in enumerate(sorted_channels):
        marker = " <-- range check" if ch == range_channel else ""
        print(f"  [{i}] {channel_name(ch)}{marker}")
    print()
    print("Detection Logic:")
    print(f"  ADC {high_range[0]}-{high_range[1]} -> {oh_name} active")
    print(f"  ADC {mid_range[0]}-{mid_range[1]} -> {om_name} active")
    if ol_port:
        print(f"  ADC {low_range[0]}-{low_range[1]} -> {ol_name} active")
    else:
        print(f"  ADC {low_range[0]}-{low_range[1]} -> (no GPIO)")
    print()
    print("SWD-readable state:")
    print("  adc_buffer[128]   - ring buffer of raw 12-bit ADC samples (DMA-filled)")
    print("  adc_buffer_index  - DMA write position snapshot (u16)")
    print("  adc_last_value    - last range-checked value (u16)")
    print("  adc_isr_count     - TIM3 ISR tick count (u32)")
    print("  adc_range_state   - current range (0=none,1=low,2=mid,3=high)")
    if indicator_pin is not None:
        print("  indicator_lut_index  - current breathing LUT position (u8)")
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


def parse_channel_list(s: str) -> List[int]:
    """Parse a comma-separated channel list like '2,8,9,12'."""
    return [int(x.strip()) for x in s.split(',')]


# ---------------------------------------------------------------------------
# TOML config presets
#
# A config is a TOML file describing one board setup. Keys are grouped into
# readable tables and map onto generate_adc_monitor_shellcode() kwargs. The
# Makefile selects one by name (configs/<name>.toml); the loader turns it into
# a kwargs dict, and CLI flags (main()) then override individual keys.
# Requires Python 3.11+ for stdlib tomllib.
#
# Schema (ranges are "MIN-MAX" strings; pins are "PA11" strings):
#
#   name        = "bd0053-pwm"        # optional; defaults to filename stem
#   description = "..."               # optional; free text
#
#   [adc]
#   channels = [2, 8, 9, 12]          # scanned channels (list or "2,8,9,12")
#   range_channel = 2                 # channel compared against the ranges
#
#   [outputs]                         # GPIO/PWM range outputs
#   high = "PA11"; mid = "PB3"; low = "PA15"   # low omitted -> no LOW gpio
#   active_high = false               # false = active-low pFET gates
#   high_range = "3500-4095"; mid_range = "350-500"; low_range = "0-100"
#
#   [pwm]                             # optional; TIM1 PWM instead of GPIO bang
#   enabled = true
#   duty_high = 80.0; duty_mid = 10.0
#
#   [indicator]                       # optional breathing LED (PWM mode)
#   pin = "PA11"; active_high = false
#   speed = 0.167                     # base breathing Hz
#   warning_mv = 3500; low_mv = 3300  # VCC thresholds (need VREFINT)
#   skip_warning = 4; skip_low = 8    # LUT step/tick at each threshold
#
#   [deep_sleep]                      # optional; both triggers 0 = disabled
#   timeout_hours = 8.0
#   battery_mv = 0
#   charger_wake_pins = ["PF0", "PB5"]   # wake-on-bus-power ~CHG pins
#
#   sysclk_mhz = 24.0
#   ram_addr   = "0x20000A00"
# ---------------------------------------------------------------------------

_KNOWN_TOP = {"name", "description", "sysclk_mhz", "ram_addr",
              "adc", "outputs", "pwm", "indicator", "deep_sleep"}
_KNOWN_TABLE = {
    "adc": {"channels", "range_channel"},
    "outputs": {"high", "mid", "low", "active_high",
                "high_range", "mid_range", "low_range"},
    "pwm": {"enabled", "duty_high", "duty_mid"},
    "indicator": {"pin", "active_high", "speed", "warning_mv", "low_mv",
                  "skip_warning", "skip_low"},
    "deep_sleep": {"timeout_hours", "battery_mv", "charger_wake_pins"},
}


def _reject_unknown(keys, allowed, where):
    unknown = sorted(set(keys) - allowed)
    if unknown:
        raise ValueError(
            f"unknown key(s) {unknown} in {where}; allowed: {sorted(allowed)}")


def _as_channel_list(v):
    """Accept a TOML list [2,8,9] or a "2,8,9" string."""
    return parse_channel_list(v) if isinstance(v, str) else [int(x) for x in v]


def load_config(name_or_path: str) -> dict:
    """Load a config preset TOML by name (configs/<name>.toml) or path."""
    p = Path(name_or_path)
    if not p.exists():
        p = CONFIGS_DIR / f"{name_or_path}.toml"
    if not p.exists():
        raise FileNotFoundError(
            f"config {name_or_path!r} not found "
            f"(looked in {CONFIGS_DIR} and as a path)")
    with open(p, "rb") as f:
        return resolve_config(tomllib.load(f))


def resolve_config(toml: dict) -> dict:
    """Turn a parsed config TOML into generate_adc_monitor_shellcode() kwargs.

    Unset optional fields are omitted so the function's own defaults apply;
    CLI flags in main() override on top of the returned dict.
    """
    _reject_unknown(toml, _KNOWN_TOP, "config")
    for table, allowed in _KNOWN_TABLE.items():
        if table in toml:
            if not isinstance(toml[table], dict):
                raise ValueError(f"[{table}] must be a table")
            _reject_unknown(toml[table], allowed, f"[{table}]")

    kw: dict = {}

    if "sysclk_mhz" in toml:
        kw["sysclk_hz"] = int(float(toml["sysclk_mhz"]) * 1e6)
    if "ram_addr" in toml:
        ram = toml["ram_addr"]
        kw["ram_address"] = int(ram, 0) if isinstance(ram, str) else int(ram)

    adc = toml.get("adc", {})
    if "channels" in adc:
        kw["adc_channels"] = _as_channel_list(adc["channels"])
    if "range_channel" in adc:
        kw["range_channel"] = adc["range_channel"]

    out = toml.get("outputs", {})
    if "high" in out:
        kw["output_high_pin"] = out["high"]
    if "mid" in out:
        kw["output_mid_pin"] = out["mid"]
    # An omitted "low" means no LOW gpio (matches --no-low-gpio).
    kw["output_low_pin"] = out.get("low")
    if "high_range" in out:
        kw["high_range"] = parse_range(out["high_range"])
    if "mid_range" in out:
        kw["mid_range"] = parse_range(out["mid_range"])
    if "low_range" in out:
        kw["low_range"] = parse_range(out["low_range"])
    if "active_high" in out:
        lvl = 1 if out["active_high"] else 0
        kw["output_high_active"] = lvl
        kw["output_mid_active"] = lvl
        kw["output_low_active"] = lvl

    pwm = toml.get("pwm")
    if pwm is not None:
        kw["pwm_mode"] = pwm.get("enabled", True)
        if "duty_high" in pwm:
            kw["pwm_duty_high"] = pwm["duty_high"]
        if "duty_mid" in pwm:
            kw["pwm_duty_mid"] = pwm["duty_mid"]

    ind = toml.get("indicator")
    if ind is not None and ind.get("pin"):
        kw["indicator_pin"] = ind["pin"]
        kw["indicator_active_low"] = not ind.get("active_high", False)
        if "speed" in ind:
            kw["indicator_speed"] = ind["speed"]
        if "warning_mv" in ind:
            kw["indicator_warning_mv"] = ind["warning_mv"]
        if "low_mv" in ind:
            kw["indicator_low_mv"] = ind["low_mv"]
        if "skip_warning" in ind:
            kw["indicator_skip_warning"] = ind["skip_warning"]
        if "skip_low" in ind:
            kw["indicator_skip_low"] = ind["skip_low"]

    ds = toml.get("deep_sleep")
    if ds is not None:
        if "timeout_hours" in ds:
            kw["deep_sleep_timeout_hours"] = ds["timeout_hours"]
        if "battery_mv" in ds:
            kw["deep_sleep_battery_mv"] = ds["battery_mv"]
        pins = ds.get("charger_wake_pins")
        kw["charger_wake_pins"] = list(pins) if pins else None

    return kw


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Generate ADC monitor shellcode for PY32F030",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Default: scan CH2,CH8,CH9,CH11 with range check on CH2
  python adc_monitor_generator.py

  # Single channel (legacy-style)
  python adc_monitor_generator.py --adc-channels 2

  # Custom channels with VREFINT
  python adc_monitor_generator.py --adc-channels 2,8,9,12

  # Custom range-check channel
  python adc_monitor_generator.py --adc-channels 2,8,9,12 --range-channel 8

  # Custom ranges
  python adc_monitor_generator.py --high-range 3000-4095 --mid-range 200-800

  # No low-range GPIO output
  python adc_monitor_generator.py --no-low-gpio

  # Active-high outputs (default is active-low for PFET gates)
  python adc_monitor_generator.py --active-high

  # Save build artifacts
  python adc_monitor_generator.py --save-output ./build

  # Deep sleep after 8 hours
  python adc_monitor_generator.py --deep-sleep-timeout 8

  # Deep sleep when battery drops to 3.9V
  python adc_monitor_generator.py --deep-sleep-battery 3900

  # Both triggers
  python adc_monitor_generator.py --deep-sleep-timeout 8 --deep-sleep-battery 3900
        """
    )

    # The normal path is a TOML config preset; CLI flags override individual
    # keys on top of it. Flag defaults are None (or False for store_true) so an
    # unpassed flag never clobbers a preset value.
    parser.add_argument('--config', '-c', default=None,
                        help='TOML config preset by name (configs/<name>.toml) '
                             'or path; CLI flags override its keys')
    parser.add_argument('--adc-channels', type=str, default=None,
                        help='Comma-separated ADC channels to scan (default: 2,8,9,12)')
    parser.add_argument('--range-channel', type=int, default=None,
                        help='Channel to use for GPIO range comparison (default: 2)')
    parser.add_argument('--output-high', type=str, default=None,
                        help='GPIO for HIGH_RANGE indicator (default: PA11)')
    parser.add_argument('--output-mid', type=str, default=None,
                        help='GPIO for MID_RANGE indicator (default: PB3)')
    parser.add_argument('--output-low', type=str, default=None,
                        help='GPIO for LOW_RANGE indicator (default: PA15)')
    parser.add_argument('--no-low-gpio', action='store_true', default=False,
                        help='Disable LOW_RANGE GPIO output')

    parser.add_argument('--high-range', type=str, default=None,
                        help='HIGH range as MIN-MAX (default: 3500-4095)')
    parser.add_argument('--mid-range', type=str, default=None,
                        help='MID range as MIN-MAX (default: 350-500)')
    parser.add_argument('--low-range', type=str, default=None,
                        help='LOW range as MIN-MAX (default: 0-100)')

    parser.add_argument('--active-high', action='store_true', default=False,
                        help='Outputs are active-high (default: active-low for PFET gates)')

    parser.add_argument('--ram-addr', type=lambda x: int(x, 0), default=None,
                        help='Target RAM address (default: 0x20000A00)')
    parser.add_argument('--sysclk-mhz', type=float, default=None,
                        help='System clock in MHz (default: 24.0)')
    parser.add_argument('--save-output', type=str,
                        help='Directory to save build artifacts')
    parser.add_argument('--output-hex', action='store_true',
                        help='Print shellcode as hex')

    parser.add_argument('--deep-sleep-timeout', type=float, default=None,
                        help='Hours before entering deep sleep (0 = disabled, e.g. 8)')
    parser.add_argument('--deep-sleep-battery', type=int, default=None,
                        help='Battery voltage threshold in mV for deep sleep (0 = disabled, e.g. 3900)')

    parser.add_argument('--pwm-mode', action='store_true', default=False,
                        help='Use TIM1 PWM on PB3 (CH2) and PA11 (CH4) instead of GPIO bang. '
                             'Switch position controls duty cycle: OFF=0%%, MID and HIGH '
                             'set by --pwm-duty-mid / --pwm-duty-high')
    parser.add_argument('--pwm-duty-high', type=float, default=None,
                        help='PWM duty %% for the HIGH switch position (default: 80)')
    parser.add_argument('--pwm-duty-mid', type=float, default=None,
                        help='PWM duty %% for the MID switch position (default: 10)')

    parser.add_argument('--indicator-pin', type=str, default=None,
                        help='GPIO for the breathing indicator LED (PWM mode only). '
                             'The range output uses TIM1_CH2/PB3, so the indicator must '
                             'use PA11 (TIM1_CH4). Default: disabled')
    parser.add_argument('--indicator-active-high', action='store_true', default=False,
                        help='Indicator PWM is active-HIGH (default: active-LOW for pFET gate)')
    parser.add_argument('--indicator-speed', type=float, default=None,
                        help='Base indicator breathing frequency in Hz (default: 0.1 = 10s cycle)')
    parser.add_argument('--indicator-warning-mv', type=int, default=None,
                        help='VCC below this (mV) breathes 2x faster (0 = disabled). '
                             'Default: 3500 (1S LiPo warning). Needs VREFINT (CH12)')
    parser.add_argument('--indicator-skip-warning', type=int, default=None,
                        help='LUT indices stepped per tick at warning battery (default: 4 = 4x rate)')
    parser.add_argument('--indicator-skip-low', type=int, default=None,
                        help='LUT indices stepped per tick at low battery (default: 8 = 8x rate)')
    parser.add_argument('--charger-wake-pins', type=str, default=None,
                        help='Two comma-separated ~CHG pins for wake-on-bus-power, e.g. PF0,PB5 (default: disabled)')
    parser.add_argument('--indicator-low-mv', type=int, default=None,
                        help='VCC below this (mV) breathes 4x faster (0 = disabled). '
                             'Default: 3300 (1S LiPo low). Needs VREFINT (CH12)')

    args = parser.parse_args()

    # Layer 1: config preset (if any) becomes the base kwargs.
    try:
        kwargs = load_config(args.config) if args.config else {}
    except (FileNotFoundError, ValueError, tomllib.TOMLDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    # Layer 2: explicit CLI flags override individual keys. Each is applied
    # only when the flag was actually passed (not left at its None default).
    def override(kwarg, value, transform=lambda v: v):
        if value is not None:
            kwargs[kwarg] = transform(value)

    override('adc_channels', args.adc_channels, parse_channel_list)
    override('range_channel', args.range_channel)
    override('output_high_pin', args.output_high)
    override('output_mid_pin', args.output_mid)
    override('output_low_pin', args.output_low)
    override('high_range', args.high_range, parse_range)
    override('mid_range', args.mid_range, parse_range)
    override('low_range', args.low_range, parse_range)
    override('ram_address', args.ram_addr)
    override('sysclk_hz', args.sysclk_mhz, lambda mhz: int(mhz * 1e6))
    override('save_output', args.save_output)
    override('deep_sleep_timeout_hours', args.deep_sleep_timeout)
    override('deep_sleep_battery_mv', args.deep_sleep_battery)
    override('pwm_duty_high', args.pwm_duty_high)
    override('pwm_duty_mid', args.pwm_duty_mid)
    override('indicator_pin', args.indicator_pin)
    override('indicator_speed', args.indicator_speed)
    override('indicator_warning_mv', args.indicator_warning_mv)
    override('indicator_low_mv', args.indicator_low_mv)
    override('indicator_skip_warning', args.indicator_skip_warning)
    override('indicator_skip_low', args.indicator_skip_low)

    # store_true flags: one-directional overrides.
    if args.no_low_gpio:
        kwargs['output_low_pin'] = None
    if args.active_high:
        kwargs['output_high_active'] = 1
        kwargs['output_mid_active'] = 1
        kwargs['output_low_active'] = 1
    if args.pwm_mode:
        kwargs['pwm_mode'] = True
    if args.indicator_active_high:
        kwargs['indicator_active_low'] = False
    if args.charger_wake_pins is not None:
        kwargs['charger_wake_pins'] = (
            [p.strip() for p in args.charger_wake_pins.split(',') if p.strip()]
            or None)

    try:
        shellcode = generate_adc_monitor_shellcode(**kwargs)
    except (ValueError, RuntimeError, TypeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    if args.output_hex:
        print("Shellcode (hex):")
        print(shellcode.hex())
        print()
    return 0


if __name__ == '__main__':
    sys.exit(main())
