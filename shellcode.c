/*
 * ADC Monitor with Ring Buffer, Multi-Channel Scan, and GPIO Range Output
 *
 * Features:
 * - ADC scans multiple channels in sequence (configurable CHSELR bitmask)
 * - ADC EOC ISR populates a 128-sample ring buffer (128*u16 = 256B RAM)
 * - TIM3 ISR (10Hz) reads latest value from buffer for GPIO range output
 * - Tracks total write count (u32) and current buffer index (u16)
 * - Supports internal VREFINT (CH11) for VCC derivation
 * - ADC runs continuous scan (~10KHz per-channel with 4 channels)
 * - WFI sleep between interrupts for power savings
 *
 * Ring buffer layout (with N channels per scan group):
 *   adc_buffer[0..N-1]     = first scan (channels in ascending order)
 *   adc_buffer[N..2N-1]    = second scan
 *   ...wraps at 128 samples
 *
 * Ranges (12-bit ADC, 0-4095):
 * - HIGH_RANGE: 3500-4095 (default) -> sets HIGH_RANGE GPIO
 * - MID_RANGE:  350-500   (default) -> sets MID_RANGE GPIO
 * - LOW_RANGE:  0-100     (default) -> sets LOW_RANGE GPIO (optional)
 */

#include "shellcode_template.h"
#include "shellcode_config.h"

// Ring buffer size (must be power of 2)
#define ADC_BUFFER_SIZE  128

// ADC/TIM/RCC/GPIO register definitions and bit masks come from py32f0xx.h
// (included via shellcode_template.h).

// =============================================================================
// Delay Functions
// =============================================================================

static inline void delay_cycles(uint32_t cycles) __attribute__((always_inline));
static inline void delay_cycles(uint32_t cycles) {
    __asm__ volatile(".syntax unified   \n"
                     "1: subs %0, #1    \n"
                     "   bne.n 1b       \n"
                     ".syntax divided   \n"
                     : "+l"(cycles)
                     :
                     : "cc");
}

static inline void delay_ms(uint32_t ms) {
    for (uint32_t i = 0; i < ms; i++) {
        delay_cycles(8000); // ~1ms at 24MHz
    }
}

// =============================================================================
// Clock Configuration
// =============================================================================

static void __attribute__((noinline)) configure_hsi_24mhz(void) {
    // Read factory calibration trim for 24MHz from OTP
    uint32_t hsi_trim = REG32(HSI_TRIM_24MHZ_ADDR);

    // Read current ICSCR, set HSI_FS to 24MHz and apply factory trim
    uint32_t icscr = RCC->ICSCR;
    icscr = (icscr & ~RCC_ICSCR_HSI_FS_Msk) | RCC_ICSCR_HSI_FS_24MHZ;
    icscr = (icscr & ~RCC_ICSCR_HSI_TRIM_Msk) | (hsi_trim & RCC_ICSCR_HSI_TRIM_Msk);
    RCC->ICSCR = icscr;

    // Wait for HSI ready
    uint32_t timeout = 10000;
    while (!(RCC->CR & RCC_CR_HSIRDY) && timeout--)
        delay_cycles(10);
}

// =============================================================================
// Watchdog
// =============================================================================

static inline void iwdg_kick(void) __attribute__((always_inline));
static inline void iwdg_kick(void) {
    // REG32(IWDG_KR) = IWDG_KEY_RELOAD;
}

// =============================================================================
// Global State (all readable via SWD by host)
// =============================================================================

// 128-sample ring buffer (256 bytes RAM)
volatile uint16_t adc_buffer[ADC_BUFFER_SIZE];

// Current write position in ring buffer
volatile uint16_t adc_buffer_index = 0;

// Total number of samples written since boot
volatile uint32_t adc_write_count = 0;

// Overrun counter
volatile uint16_t adc_overrun_count = 0;

// Position within current scan group (0..ADC_NUM_CHANNELS-1)
// Reset to 0 on EOSEQ. Used to track which channel each EOC corresponds to.
volatile uint16_t adc_scan_position = 0;

// Dedicated slot holding the most recent range-check channel value.
// Updated by the EOC ISR whenever it sees the range-check channel,
// so TIM3 can just read this directly without buffer arithmetic.
volatile uint16_t adc_range_latest = 0;

// Legacy state for GPIO range output (still useful for SWD reads)
volatile uint16_t adc_last_value = 0;
volatile uint32_t adc_isr_count = 0;
volatile uint8_t adc_range_state = 0; // 0=none, 1=low, 2=mid, 3=high

// Deep sleep state (readable via SWD)
volatile uint8_t sleep_requested = 0;  // 1 = main loop should enter stop mode
volatile uint8_t sleep_state = 0;      // 0=active, 1=sleeping (for SWD host)
volatile uint32_t sleep_check_count = 0;  // main loop iterations
volatile uint32_t sleep_enter_count = 0;  // enter_deep_sleep calls

#if DEEP_SLEEP_BATTERY_MV > 0
volatile uint8_t vrefint_low_count = 0; // consecutive low-battery readings
#endif

// RAM vector table - must be aligned to 256 bytes for 48-entry vector table
__attribute__((section(".bss"), aligned(256))) uint32_t ram_vector_table[48];

// =============================================================================
// ADC Functions
// =============================================================================

static void __attribute__((noinline)) adc_force_disable(void) {
    if (ADC1->CR & ADC_CR_ADSTART) {
        ADC1->CR |= ADC_CR_ADSTP;
        uint32_t timeout = 10000;
        while ((ADC1->CR & ADC_CR_ADSTP) && timeout--)
            delay_cycles(10);
    }
    if (ADC1->CR & ADC_CR_ADEN) {
        ADC1->CR &= ~ADC_CR_ADEN;
        uint32_t timeout = 10000;
        while ((ADC1->CR & ADC_CR_ADEN) && timeout--)
            delay_cycles(10);
    }
    ADC1->ISR = 0xFFFF;
    ADC1_COMMON->CCR &= ~(ADC_CCR_VREFEN | ADC_CCR_TSEN);
    delay_ms(1);
}

static void __attribute__((noinline)) adc_init(void) {
    // Enable ADC clock
    RCC->APBENR2 |= RCC_APBENR2_ADCEN;
    delay_ms(1);

    // Force disable for clean state
    iwdg_kick();
    adc_force_disable();
    iwdg_kick();

    // Configure external ADC pins as analog (MODER = 11)
    adc_configure_pins();

    // Enable internal channels if needed
#if ADC_USES_VREFINT
    ADC1_COMMON->CCR |= ADC_CCR_VREFEN;
    delay_ms(1); // VREFINT stabilization
#endif
#if ADC_USES_TEMPSENSOR
    ADC1_COMMON->CCR |= ADC_CCR_TSEN;
    delay_ms(2); // Temp sensor stabilization
#endif

    // Calibrate ADC (must be disabled)
    iwdg_kick();
    ADC1->CR = ADC_CR_ADCAL;
    uint32_t timeout = 10000;
    while ((ADC1->CR & ADC_CR_ADCAL) && timeout--)
        delay_cycles(100);
    delay_ms(1);
    iwdg_kick();

    // Configure ADC:
    // - Continuous mode: auto-restarts scan sequence after all channels done
    // - WAIT mode: hardware won't start next conversion until DR is read
    //   (prevents overrun - EOC ISR must read DR before next conversion)
    // - OVRMOD: if overrun occurs anyway, DR gets latest value
    //
    // With async ADC clock (~14MHz), 71.5+12.5=84 cycles per channel,
    // 4 channels = 336 cycles per scan = ~41.7KHz scan rate, ~10KHz/channel
    ADC1->CFGR1 = ADC_CFGR1_CONT | ADC_CFGR1_WAIT | ADC_CFGR1_OVRMOD;
    ADC1->CFGR2 = 0;   // Async clock mode
    ADC1->SMPR = 0x07; // 239.5cycles sampling time

    // Select all channels for scan (hardware converts in ascending order)
    ADC1->CHSELR = ADC_CHSELR_MASK;

    // Enable ADC (but do NOT enable interrupts or start conversions yet -
    // vector table and NVIC must be set up first by caller)
    ADC1->CR = ADC_CR_ADEN;
    delay_ms(2); // Wait for ADC stabilization (PY32 has no ADRDY flag)
}

static inline void adc_start(void) {
    // Enable EOC interrupt and start continuous conversions.
    // MUST be called after vector table and NVIC are configured.
    ADC1->IER = ADC_IER_EOCIE;
    ADC1->CR |= ADC_CR_ADSTART;
}

// =============================================================================
// GPIO Output Helpers
// =============================================================================

static inline void gpio_set(uint32_t gpio_base, uint32_t pin,
                            uint32_t active_high) {
    GPIO_TypeDef *gpio = (GPIO_TypeDef *)gpio_base;
    if (active_high) {
        gpio->BSRR = (1U << pin); // Set pin HIGH
    } else {
        gpio->BSRR = (1U << (pin + 16)); // Set pin LOW
    }
}

static inline void gpio_clear(uint32_t gpio_base, uint32_t pin,
                               uint32_t active_high) {
    GPIO_TypeDef *gpio = (GPIO_TypeDef *)gpio_base;
    if (active_high) {
        gpio->BSRR = (1U << (pin + 16)); // Set pin LOW (inactive)
    } else {
        gpio->BSRR = (1U << pin); // Set pin HIGH (inactive)
    }
}

// =============================================================================
// ADC End-Of-Conversion Interrupt Handler
// =============================================================================

void ADC_COMP_IRQHandler(void) __attribute__((interrupt, used));
void ADC_COMP_IRQHandler(void) {
    uint32_t isr = ADC1->ISR;

    // Check for overrun
    if (isr & ADC_ISR_OVR) {
        ADC1->ISR = ADC_ISR_OVR;
        adc_overrun_count++;
    }

    // EOC: read DR (clears EOC flag) and store in ring buffer.
    // Must handle EOC BEFORE EOSEQ, because on the last channel of a group
    // both flags fire simultaneously - we need to process this sample with
    // the current scan_position, THEN reset for the next group.
    if (isr & ADC_ISR_EOC) {
        uint16_t val = ADC1->DR & 0x0FFF;

        // Store in ring buffer
        uint16_t idx = adc_buffer_index;
        adc_buffer[idx] = val;
        idx++;
        if (idx >= ADC_BUFFER_SIZE)
            idx = 0;
        adc_buffer_index = idx;
        adc_write_count++;

        // If this is the range-check channel, latch its value
        if (adc_scan_position == ADC_RANGE_CH_INDEX)
            adc_range_latest = val;

        adc_scan_position++;
    }

    // EOSEQ: end of full scan sequence - reset position for next group.
    // Checked AFTER EOC so the last channel's sample uses the correct position.
    if (isr & ADC_ISR_EOSEQ) {
        ADC1->ISR = ADC_ISR_EOSEQ;
        adc_scan_position = 0;
    }
}

// =============================================================================
// TIM3 Interrupt Handler (10Hz) - GPIO range output from ring buffer
// =============================================================================

void TIM3_IRQHandler(void) __attribute__((interrupt, used));
void TIM3_IRQHandler(void) {
    // Clear interrupt flag
    TIM3->SR = ~TIM_SR_UIF;

    // Kick watchdog
    iwdg_kick();

    // Read the range-check channel's latest value, latched by the EOC ISR
    // uint16_t adc_val = adc_range_latest;

    // Read the range-check channel's latest value from the ring buffer.
    // The buffer is written in channel-ascending order within each scan group,
    // so we look back ADC_NUM_CHANNELS - ADC_RANGE_CH_INDEX samples to find
    // the most recent value for our channel of interest.
    uint16_t adc_val = 0;
    uint16_t idx = 0, pos = 0;
    if (adc_write_count >= ADC_NUM_CHANNELS) {
        // Lock-free read to ensure consistency if the ADC ISR fires mid-read
        do {
            idx = adc_buffer_index;
            pos = adc_scan_position;
        } while (idx != adc_buffer_index);

        // Calculate how far back our desired channel's latest sample is.
        // If we already passed it in the current incomplete scan group,
        // we just look back within this group.
        // If we haven't reached it yet, we must look back to the previous
        // complete scan.
        uint16_t offset = (pos > ADC_RANGE_CH_INDEX)
                              ? (pos - ADC_RANGE_CH_INDEX)
                              : (pos + ADC_NUM_CHANNELS - ADC_RANGE_CH_INDEX);

        uint16_t target = (idx + ADC_BUFFER_SIZE - offset) % ADC_BUFFER_SIZE;
        adc_val = adc_buffer[target];
    }
    adc_last_value = adc_val;
    adc_isr_count++;

    // Determine range and set outputs
    int in_high = (adc_val >= HIGH_RANGE_MIN && adc_val <= HIGH_RANGE_MAX);
    int in_mid = (adc_val >= MID_RANGE_MIN && adc_val <= MID_RANGE_MAX);
    int in_low = (adc_val >= LOW_RANGE_MIN && adc_val <= LOW_RANGE_MAX);

    adc_range_state = in_high ? 3 : (in_mid ? 2 : (in_low ? 1 : 0));

    // HIGH_RANGE output
    if (in_high) {
        gpio_set(OUTPUT_HIGH_GPIO_BASE, OUTPUT_HIGH_PIN, OUTPUT_HIGH_ACTIVE);
    } else {
        gpio_clear(OUTPUT_HIGH_GPIO_BASE, OUTPUT_HIGH_PIN, OUTPUT_HIGH_ACTIVE);
    }

    // MID_RANGE output
    if (in_mid) {
        gpio_set(OUTPUT_MID_GPIO_BASE, OUTPUT_MID_PIN, OUTPUT_MID_ACTIVE);
    } else {
        gpio_clear(OUTPUT_MID_GPIO_BASE, OUTPUT_MID_PIN, OUTPUT_MID_ACTIVE);
    }

    // LOW_RANGE output (optional)
#if HAS_LOW_RANGE_GPIO
    if (in_low) {
        gpio_set(OUTPUT_LOW_GPIO_BASE, OUTPUT_LOW_PIN, OUTPUT_LOW_ACTIVE);
    } else {
        gpio_clear(OUTPUT_LOW_GPIO_BASE, OUTPUT_LOW_PIN, OUTPUT_LOW_ACTIVE);
    }
#endif

    // ---- Deep sleep trigger checks ----

#if DEEP_SLEEP_TIMEOUT_TICKS > 0
    if (adc_isr_count >= DEEP_SLEEP_TIMEOUT_TICKS)
        sleep_requested = 1;
#endif

#if DEEP_SLEEP_BATTERY_MV > 0
    // VCC = 1.2V * 4095 / vrefint_raw
    // Low battery when vrefint_raw > 1.2 * 4095 / (BATTERY_MV / 1000.0)
    // = 4914000 / BATTERY_MV
    // Precomputed as DEEP_SLEEP_VREFINT_THRESHOLD in config header
    if (adc_write_count >= ADC_NUM_CHANNELS) {
        // Read latest VREFINT from ring buffer (it's the last channel in
        // ascending order, so index ADC_NUM_CHANNELS-1 within each group)
        uint16_t vref_offset =
            (pos > (ADC_NUM_CHANNELS - 1))
                ? (pos - (ADC_NUM_CHANNELS - 1))
                : (pos + ADC_NUM_CHANNELS - (ADC_NUM_CHANNELS - 1));
        uint16_t vref_target =
            (idx + ADC_BUFFER_SIZE - vref_offset) % ADC_BUFFER_SIZE;
        uint16_t vrefint_val = adc_buffer[vref_target];

        if (vrefint_val > DEEP_SLEEP_VREFINT_THRESHOLD) {
            vrefint_low_count++;
            if (vrefint_low_count >= 10)
                sleep_requested = 1;
        } else {
            vrefint_low_count = 0;
        }
    }
#endif
}

// =============================================================================
// Timer Setup
// =============================================================================

static inline void timer_init_100ms(void) __attribute__((always_inline));
static inline void timer_init_100ms(void) {
    // Enable TIM3 clock
    RCC->APBENR1 |= RCC_APBENR1_TIM3EN;
    for (volatile int i = 0; i < 100; i++)
        ;

    // PSC = (SYSCLK_HZ / 1000) - 1 -> 1kHz tick rate
    // ARR = 99 -> 100ms period (10Hz)
    TIM3->PSC = (SYSCLK_HZ / 1000) - 1;
    TIM3->ARR = 99;

    // Generate update event to load shadow registers
    TIM3->EGR = TIM_EGR_UG;
    TIM3->SR = 0;
    TIM3->CNT = 0;

    // Enable update interrupt
    TIM3->DIER = TIM_DIER_UIE;

    // Setup RAM vector table
    uint32_t *current_vectors = (uint32_t *)SCB->VTOR;
    for (int i = 0; i < 48; i++) {
        ram_vector_table[i] = current_vectors[i];
    }
    ram_vector_table[16 + TIM3_IRQn] = (uint32_t)TIM3_IRQHandler;
    ram_vector_table[16 + ADC_COMP_IRQn] = (uint32_t)ADC_COMP_IRQHandler;
    SCB->VTOR = (uint32_t)ram_vector_table;

    // Enable both TIM3 and ADC interrupts in NVIC
    NVIC->ISER[0] = (1U << TIM3_IRQn) | (1U << ADC_COMP_IRQn);

    // Start timer (ADC already free-running; TIM3 just does GPIO + watchdog)
    TIM3->CR1 = TIM_CR1_CEN;
}

// =============================================================================
// Deep Sleep (Stop Mode with Low Power Regulator)
// =============================================================================

#if DEEP_SLEEP_TIMEOUT_TICKS > 0 || DEEP_SLEEP_BATTERY_MV > 0

// -- Wake pin EXTI configuration derived from WAKE_PIN_NUM --
// EXTI line number == GPIO pin number.  NVIC groups them:
//   pins 0-1  -> EXTI0_1_IRQn (5)
//   pins 2-3  -> EXTI2_3_IRQn (6)
//   pins 4-15 -> EXTI4_15_IRQn (7)
#define WAKE_EXTI_BIT       (1U << WAKE_PIN_NUM)

#if WAKE_PIN_NUM <= 1
#define WAKE_EXTI_IRQn      EXTI0_1_IRQn
#elif WAKE_PIN_NUM <= 3
#define WAKE_EXTI_IRQn      EXTI2_3_IRQn
#else
#define WAKE_EXTI_IRQn      EXTI4_15_IRQn
#endif

// EXTICR register index (0 for pins 0-3, 1 for 4-7, 2 for 8-11)
// Field position within register: each pin uses 8 bits, 2-bit port selector
#define WAKE_EXTICR_IDX     (WAKE_PIN_NUM / 4)
#define WAKE_EXTICR_SHIFT   ((WAKE_PIN_NUM % 4) * 8)
#define WAKE_EXTICR_MASK    (0x3U << WAKE_EXTICR_SHIFT)

// Minimal EXTI ISR - just clears the pending bit to allow WFI to return
void Wake_EXTI_IRQHandler(void) __attribute__((interrupt, used));
void Wake_EXTI_IRQHandler(void) { EXTI->PR = WAKE_EXTI_BIT; }

static void __attribute__((noinline)) enter_deep_sleep(void) {
    // -- 1. Stop peripherals --
    // Stop ADC
    adc_force_disable();

    // Stop TIM3
    TIM3->CR1 = 0;
    TIM3->DIER = 0;
    TIM3->SR = 0;

    // Disable ADC and TIM3 interrupts in NVIC and clear any pending flags.
    // A pending interrupt (even if disabled) will wake WFI/stop mode.
    NVIC->ICER[0] = (1U << TIM3_IRQn) | (1U << ADC_COMP_IRQn);
    NVIC->ICPR[0] = (1U << TIM3_IRQn) | (1U << ADC_COMP_IRQn);

    // -- 2. Set output GPIOs inactive (high for active-low) --
    gpio_clear(OUTPUT_HIGH_GPIO_BASE, OUTPUT_HIGH_PIN, OUTPUT_HIGH_ACTIVE);
    gpio_clear(OUTPUT_MID_GPIO_BASE, OUTPUT_MID_PIN, OUTPUT_MID_ACTIVE);
#if HAS_LOW_RANGE_GPIO
    gpio_clear(OUTPUT_LOW_GPIO_BASE, OUTPUT_LOW_PIN, OUTPUT_LOW_ACTIVE);
#endif

    // -- 3. Reconfigure wake pin from analog to digital input --
    // MODER = 00 (input), pull direction set after reading pin state
    {
        GPIO_TypeDef *wake_gpio = (GPIO_TypeDef *)WAKE_PIN_GPIO_BASE;
        uint32_t moder = wake_gpio->MODER;
        moder &= ~(3U << (WAKE_PIN_NUM * 2)); // Clear to input mode
        wake_gpio->MODER = moder;

        // Brief settle time for the input buffer
        delay_cycles(100);

        // Read current pin state to pick the opposite edge trigger.
        // If pin is already high, wake on falling edge (pull-up to hold).
        // If pin is low, wake on rising edge (pull-down to hold).
        uint32_t pin_high = wake_gpio->IDR & (1U << WAKE_PIN_NUM);

        uint32_t pupdr = wake_gpio->PUPDR;
        pupdr &= ~(3U << (WAKE_PIN_NUM * 2));
        pupdr |= ((pin_high ? 1U : 2U) << (WAKE_PIN_NUM * 2)); // 1=pull-up, 2=pull-down
        wake_gpio->PUPDR = pupdr;

        // -- 4. Configure EXTI for wake pin (opposite edge from current state) --
        // Map wake pin's port to its EXTI line via EXTICR
        EXTI->EXTICR[WAKE_EXTICR_IDX] =
            (EXTI->EXTICR[WAKE_EXTICR_IDX] & ~WAKE_EXTICR_MASK) |
            ((uint32_t)WAKE_PIN_PORT_NUM << WAKE_EXTICR_SHIFT);

        // Trigger on the opposite edge from current state
        if (pin_high) {
            // Pin is high -> wake on falling edge
            EXTI->FTSR |= WAKE_EXTI_BIT;
            EXTI->RTSR &= ~WAKE_EXTI_BIT;
        } else {
            // Pin is low -> wake on rising edge
            EXTI->RTSR |= WAKE_EXTI_BIT;
            EXTI->FTSR &= ~WAKE_EXTI_BIT;
        }
    }

    // Unmask EXTI line
    EXTI->IMR |= WAKE_EXTI_BIT;

    // Install EXTI handler in RAM vector table and enable in NVIC
    ram_vector_table[16 + WAKE_EXTI_IRQn] = (uint32_t)Wake_EXTI_IRQHandler;
    NVIC->ISER[0] = (1U << WAKE_EXTI_IRQn);

    // -- 5. Disable unused peripheral clocks --
    RCC->APBENR2 &= ~RCC_APBENR2_ADCEN;
    RCC->APBENR1 &= ~RCC_APBENR1_TIM3EN;

    // -- 6. Configure PWR for Stop Mode with Low Power Regulator --
    RCC->APBENR1 |= RCC_APBENR1_PWREN;
    delay_cycles(100);

    // LPR = 1 (Low Power Regulator), VOS = 1 (drop to 1.0V core)
    // Keep SRAM_RETV at default (0b111) for full SRAM retention
    PWR->CR1 |= PWR_CR1_LPR | PWR_CR1_VOS;

    // -- 7. Enter Stop Mode --
    sleep_state = 1;

    // Clear all pending interrupt sources before entering stop mode.
    // Any pending IRQ (even if disabled in NVIC) will wake WFI immediately.
    EXTI->PR = 0xFFFFFFFF;
    NVIC->ICPR[0] = 0xFFFFFFFF;

    // Set SLEEPDEEP bit
    SCB->SCR |= SCB_SCR_SLEEPDEEP_Msk;

    // Memory barrier + sleep
    __asm__ volatile("dsb\n isb\n wfi\n");

    // --- MCU WAKES UP HERE --- //

    // Clear SLEEPDEEP so normal WFI works again
    SCB->SCR &= ~SCB_SCR_SLEEPDEEP_Msk;

    sleep_state = 0;
}

static void __attribute__((noinline)) post_wake_resume(void) {
    // After Stop Mode, MCU is running on HSI at 8MHz.
    // Restore 24MHz before re-enabling peripherals.
    configure_hsi_24mhz();

    // -- Tear down EXTI wake source --
    EXTI->IMR &= ~WAKE_EXTI_BIT;
    EXTI->RTSR &= ~WAKE_EXTI_BIT;
    NVIC->ICER[0] = (1U << WAKE_EXTI_IRQn);

    // -- Reconfigure wake pin back to analog for ADC --
    {
        GPIO_TypeDef *wake_gpio = (GPIO_TypeDef *)WAKE_PIN_GPIO_BASE;
        uint32_t pupdr = wake_gpio->PUPDR;
        pupdr &= ~(3U << (WAKE_PIN_NUM * 2)); // No pull
        wake_gpio->PUPDR = pupdr;

        uint32_t moder = wake_gpio->MODER;
        moder |= (3U << (WAKE_PIN_NUM * 2)); // Analog mode
        wake_gpio->MODER = moder;
    }

    // -- Re-enable peripheral clocks and re-init --
    adc_init();

    // Re-init TIM3 (also re-enables NVIC for TIM3 + ADC)
    timer_init_100ms();

    // Restart ADC conversions
    adc_start();

    // Reset sleep triggers for another cycle
    adc_isr_count = 0;
    sleep_requested = 0;
#if DEEP_SLEEP_BATTERY_MV > 0
    vrefint_low_count = 0;
#endif
}

#endif /* DEEP_SLEEP_TIMEOUT_TICKS > 0 || DEEP_SLEEP_BATTERY_MV > 0 */

// =============================================================================
// Main Entry Point
// =============================================================================

__attribute__((naked, noreturn, section(".text.entry"))) void
shellcode_entry(void) {
    __asm__ volatile("ldr r0, =0x20001800\n"
                     "mov sp, r0\n"
                     "bl shellcode_main\n"
                     "1: b 1b\n" ::
                         : "r0");
}

__attribute__((noreturn)) void shellcode_main(void) {
    // Kick watchdog immediately in case flash firmware enabled IWDG
    iwdg_kick();

    // Zero BSS manually - no C runtime to do it for us in shellcode.
    // Critical: adc_buffer_index could be garbage and cause out-of-bounds
    // writes in the ADC ISR, hard-faulting the CPU.
    adc_buffer_index = 0;
    adc_write_count = 0;
    adc_overrun_count = 0;
    adc_scan_position = 0;
    adc_range_latest = 0;
    adc_last_value = 0;
    adc_isr_count = 0;
    adc_range_state = 0;
    sleep_requested = 0;
    sleep_state = 0;
    sleep_check_count = 0;
    sleep_enter_count = 0;
#if DEEP_SLEEP_BATTERY_MV > 0
    vrefint_low_count = 0;
#endif
    for (int i = 0; i < ADC_BUFFER_SIZE; i++)
        adc_buffer[i] = 0;

    // Configure HSI to 24MHz using factory calibration
    configure_hsi_24mhz();

    // Enable GPIO clocks for all output ports
    uint32_t rcc_iopenr = RCC->IOPENR;
    rcc_iopenr |= (1U << OUTPUT_HIGH_CLOCK_BIT);
    rcc_iopenr |= (1U << OUTPUT_MID_CLOCK_BIT);
#if HAS_LOW_RANGE_GPIO
    rcc_iopenr |= (1U << OUTPUT_LOW_CLOCK_BIT);
#endif
    RCC->IOPENR = rcc_iopenr;
    for (volatile int i = 0; i < 1000; i++)
        ;

    // Configure HIGH_RANGE output pin (MODER = 01 for output)
    GPIO_TypeDef *gpio;
    uint32_t moder_val;

    gpio = (GPIO_TypeDef *)OUTPUT_HIGH_GPIO_BASE;
    moder_val = gpio->MODER;
    moder_val &= ~(3U << (OUTPUT_HIGH_PIN * 2));
    moder_val |= (1U << (OUTPUT_HIGH_PIN * 2));
    gpio->MODER = moder_val;

    // Configure MID_RANGE output pin
    gpio = (GPIO_TypeDef *)OUTPUT_MID_GPIO_BASE;
    moder_val = gpio->MODER;
    moder_val &= ~(3U << (OUTPUT_MID_PIN * 2));
    moder_val |= (1U << (OUTPUT_MID_PIN * 2));
    gpio->MODER = moder_val;

#if HAS_LOW_RANGE_GPIO
    // Configure LOW_RANGE output pin
    gpio = (GPIO_TypeDef *)OUTPUT_LOW_GPIO_BASE;
    moder_val = gpio->MODER;
    moder_val &= ~(3U << (OUTPUT_LOW_PIN * 2));
    moder_val |= (1U << (OUTPUT_LOW_PIN * 2));
    gpio->MODER = moder_val;
#endif

    // Initialize all outputs to inactive state
    gpio_clear(OUTPUT_HIGH_GPIO_BASE, OUTPUT_HIGH_PIN, OUTPUT_HIGH_ACTIVE);
    gpio_clear(OUTPUT_MID_GPIO_BASE, OUTPUT_MID_PIN, OUTPUT_MID_ACTIVE);
#if HAS_LOW_RANGE_GPIO
    gpio_clear(OUTPUT_LOW_GPIO_BASE, OUTPUT_LOW_PIN, OUTPUT_LOW_ACTIVE);
#endif

    // Initialize ADC (configures but doesn't start conversions yet)
    adc_init();

    // Initialize timer + vector table + NVIC (must be before ADC starts)
    timer_init_100ms();

    // Now safe to start ADC - vector table and NVIC are ready
    adc_start();

    // Main loop: sleep and wait for interrupts
    while (1) {
        sleep_check_count++;
#if DEEP_SLEEP_TIMEOUT_TICKS > 0 || DEEP_SLEEP_BATTERY_MV > 0
        if (sleep_requested) {
            sleep_enter_count++;
            enter_deep_sleep();
            post_wake_resume();
            // Loop continues - firmware resumes normal operation
        }
#endif
        __asm__ volatile("wfi");
    }
}
