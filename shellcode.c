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

// =============================================================================
// Configuration (will be replaced by generator)
// =============================================================================
// clang-format off

// ADC multi-channel scan configuration
#define ADC_CHSELR_MASK     0x1304U
#define ADC_NUM_CHANNELS    4

// Which channel's data to use for GPIO range comparison
// (index within each scan group, 0-based, in channel-ascending order)
#define ADC_RANGE_CH_INDEX  0

// Internal channel enables
#define ADC_USES_VREFINT    1
#define ADC_USES_TEMPSENSOR 0

// Output GPIOs
#define OUTPUT_HIGH_GPIO_BASE   0x50000000U
#define OUTPUT_HIGH_PIN         11
#define OUTPUT_HIGH_CLOCK_BIT   0
#define OUTPUT_HIGH_ACTIVE      0

#define OUTPUT_MID_GPIO_BASE    0x50000400U
#define OUTPUT_MID_PIN          3
#define OUTPUT_MID_CLOCK_BIT    1
#define OUTPUT_MID_ACTIVE       0

#define HAS_LOW_RANGE_GPIO      1
#define OUTPUT_LOW_GPIO_BASE    0x50000000U
#define OUTPUT_LOW_PIN          15
#define OUTPUT_LOW_CLOCK_BIT    0
#define OUTPUT_LOW_ACTIVE       0

// Range thresholds (12-bit ADC: 0-4095)
#define HIGH_RANGE_MIN      3500
#define HIGH_RANGE_MAX      4095
#define MID_RANGE_MIN       350
#define MID_RANGE_MAX       500
#define LOW_RANGE_MIN       0
#define LOW_RANGE_MAX       100

// Timing
#define SYSCLK_HZ           24000000
// clang-format on

// Ring buffer size (must be power of 2)
#define ADC_BUFFER_SIZE  128

// ADC/TIM/RCC/GPIO register definitions and bit masks come from py32f0xx.h
// (included via shellcode_template.h).  Only ADC_CR_ADDIS, ADC_ISR_ADRDY,
// and NVIC_ISER are kept as local defines there.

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
volatile uint16_t adc_isr_count = 0;
volatile uint8_t adc_range_state = 0; // 0=none, 1=low, 2=mid, 3=high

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
        ADC1->CR |= ADC_CR_ADDIS;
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
    // Generated pin config code is inserted here by the generator
    // clang-format off
        RCC->IOPENR |= (1U << 0) | (1U << 1);
    delay_cycles(1000);
    {
        uint32_t moder_val = GPIOA->MODER;
        moder_val |= (3U << (2 * 2));  // PA2 analog
        GPIOA->MODER = moder_val;
    }
    {
        uint32_t moder_val = GPIOB->MODER;
        moder_val |= (3U << (0 * 2));  // PB0 analog
        moder_val |= (3U << (1 * 2));  // PB1 analog
        GPIOB->MODER = moder_val;
    }
    // clang-format on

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
    ADC1->SMPR = 0x05; // 71.5 cycles sampling time

    // Select all channels for scan (hardware converts in ascending order)
    ADC1->CHSELR = ADC_CHSELR_MASK;

    // Enable ADC (but do NOT enable interrupts or start conversions yet -
    // vector table and NVIC must be set up first by caller)
    ADC1->ISR = ADC_ISR_ADRDY;
    ADC1->CR = ADC_CR_ADEN;

    // Wait for ADC to be ready (ADRDY flag set by hardware)
    timeout = 10000;
    while (!(ADC1->ISR & ADC_ISR_ADRDY) && timeout--)
        delay_cycles(100);
    delay_ms(1);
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
    if (adc_write_count >= ADC_NUM_CHANNELS) {
        uint16_t idx, pos;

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
    for (int i = 0; i < ADC_BUFFER_SIZE; i++)
        adc_buffer[i] = 0;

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
        __asm__ volatile("wfi");
    }

    while (1) {
        __asm__ volatile("nop");
    }
}
