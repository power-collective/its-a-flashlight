/*
 * ADC Monitor with Timer-based Sampling and GPIO Range Output
 *
 * Features:
 * - ADC reads voltage on a configurable channel (continuous or single-shot)
 * - Timer interrupt compares ADC value to configurable ranges
 * - Sets HIGH_RANGE, MID_RANGE, or LOW_RANGE GPIO outputs based on voltage
 * - WFI sleep between interrupts for power savings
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

// ADC configuration
#define ADC_CHANNEL         {{ADC_CHANNEL}}
#define ADC_GPIO_BASE       {{ADC_GPIO_BASE}}
#define ADC_GPIO_PIN        {{ADC_GPIO_PIN}}
#define ADC_GPIO_PORT_IDX   {{ADC_GPIO_PORT_IDX}}
#define ADC_CONTINUOUS      {{ADC_CONTINUOUS}}

// Output GPIOs
#define OUTPUT_HIGH_GPIO_BASE   {{OUTPUT_HIGH_GPIO_BASE}}
#define OUTPUT_HIGH_PIN         {{OUTPUT_HIGH_PIN}}
#define OUTPUT_HIGH_CLOCK_BIT   {{OUTPUT_HIGH_CLOCK_BIT}}
#define OUTPUT_HIGH_ACTIVE      {{OUTPUT_HIGH_ACTIVE}}

#define OUTPUT_MID_GPIO_BASE    {{OUTPUT_MID_GPIO_BASE}}
#define OUTPUT_MID_PIN          {{OUTPUT_MID_PIN}}
#define OUTPUT_MID_CLOCK_BIT    {{OUTPUT_MID_CLOCK_BIT}}
#define OUTPUT_MID_ACTIVE       {{OUTPUT_MID_ACTIVE}}

#define HAS_LOW_RANGE_GPIO      {{HAS_LOW_RANGE_GPIO}}
#define OUTPUT_LOW_GPIO_BASE    {{OUTPUT_LOW_GPIO_BASE}}
#define OUTPUT_LOW_PIN          {{OUTPUT_LOW_PIN}}
#define OUTPUT_LOW_CLOCK_BIT    {{OUTPUT_LOW_CLOCK_BIT}}
#define OUTPUT_LOW_ACTIVE       {{OUTPUT_LOW_ACTIVE}}

// Range thresholds (12-bit ADC: 0-4095)
#define HIGH_RANGE_MIN      {{HIGH_RANGE_MIN}}
#define HIGH_RANGE_MAX      {{HIGH_RANGE_MAX}}
#define MID_RANGE_MIN       {{MID_RANGE_MIN}}
#define MID_RANGE_MAX       {{MID_RANGE_MAX}}
#define LOW_RANGE_MIN       {{LOW_RANGE_MIN}}
#define LOW_RANGE_MAX       {{LOW_RANGE_MAX}}

// Timing
#define SYSCLK_HZ           {{SYSCLK_HZ}}

// =============================================================================
// ADC Hardware Definitions
// =============================================================================

#define ADC1_BASE           0x40012400U
#define ADC_COMMON_BASE     0x40012708U

#define ADC_ISR             (ADC1_BASE + 0x00)
#define ADC_IER             (ADC1_BASE + 0x04)
#define ADC_CR              (ADC1_BASE + 0x08)
#define ADC_CFGR1           (ADC1_BASE + 0x0C)
#define ADC_CFGR2           (ADC1_BASE + 0x10)
#define ADC_SMPR            (ADC1_BASE + 0x14)
#define ADC_CHSELR          (ADC1_BASE + 0x28)
#define ADC_DR              (ADC1_BASE + 0x40)
#define ADC_CCR             (ADC_COMMON_BASE + 0x00)

#define ADC_CR_ADEN         (1 << 0)
#define ADC_CR_ADDIS        (1 << 1)
#define ADC_CR_ADSTART      (1 << 2)
#define ADC_CR_ADSTP        (1 << 4)
#define ADC_CR_ADCAL        (1 << 31)

#define ADC_ISR_ADRDY       (1 << 0)
#define ADC_ISR_EOC         (1 << 2)
#define ADC_ISR_OVR         (1 << 4)

#define ADC_CFGR1_OVRMOD    (1 << 12)  // Overrun mode: 1=DR overwritten with latest
#define ADC_CFGR1_CONT      (1 << 13)

#define ADC_CCR_VREFEN      (1 << 22)
#define ADC_CCR_TSEN        (1 << 23)

#define RCC_APBENR2         (RCC_BASE + 0x40)
#define RCC_APBENR2_ADCEN   (1 << 20)

// =============================================================================
// Timer Hardware Definitions
// =============================================================================

#define TIM3_BASE           0x40000400U
#define TIM3_CR1            (TIM3_BASE + 0x00)
#define TIM3_DIER           (TIM3_BASE + 0x0C)
#define TIM3_SR             (TIM3_BASE + 0x10)
#define TIM3_EGR            (TIM3_BASE + 0x14)
#define TIM3_CNT            (TIM3_BASE + 0x24)
#define TIM3_PSC            (TIM3_BASE + 0x28)
#define TIM3_ARR            (TIM3_BASE + 0x2C)

#define TIM_CR1_CEN         (1 << 0)
#define TIM_EGR_UG          (1 << 0)
#define TIM_DIER_UIE        (1 << 0)
#define TIM_SR_UIF          (1 << 0)

#define RCC_APBENR1         (RCC_BASE + 0x3C)
#define RCC_APBENR1_TIM3EN  (1 << 1)

// NVIC
#define NVIC_ISER           0xE000E100U
#define TIM3_IRQn           16

// GPIO PUPDR (not used for ADC analog input, but kept for reference)
#define GPIO_PUPDR_OFFSET   0x0C

// =============================================================================
// Delay Functions
// =============================================================================

static inline void delay_cycles(uint32_t cycles) __attribute__((always_inline));
static inline void delay_cycles(uint32_t cycles) {
    __asm__ volatile (
        ".syntax unified   \n"
        "1: subs %0, #1    \n"
        "   bne.n 1b       \n"
        ".syntax divided   \n"
        : "+l" (cycles)
        :
        : "cc"
    );
}

static inline void delay_ms(uint32_t ms) {
    for (uint32_t i = 0; i < ms; i++) {
        delay_cycles(8000);  // ~1ms at 24MHz
    }
}

// =============================================================================
// Watchdog
// =============================================================================

static inline void iwdg_kick(void) __attribute__((always_inline));
static inline void iwdg_kick(void) {
    REG32(IWDG_KR) = IWDG_KEY_RELOAD;
}

// =============================================================================
// Global State
// =============================================================================

volatile uint16_t adc_last_value = 0;
volatile uint16_t adc_isr_count = 0;
volatile uint8_t adc_range_state = 0;  // 0=none, 1=low, 2=mid, 3=high

// RAM vector table - must be aligned to 256 bytes for 48-entry vector table
__attribute__((section(".bss"), aligned(256)))
uint32_t ram_vector_table[48];

// =============================================================================
// ADC Functions
// =============================================================================

static void __attribute__((noinline)) adc_force_disable(void) {
    if (REG32(ADC_CR) & ADC_CR_ADSTART) {
        REG32(ADC_CR) |= ADC_CR_ADSTP;
        uint32_t timeout = 10000;
        while ((REG32(ADC_CR) & ADC_CR_ADSTP) && timeout--)
            delay_cycles(10);
    }
    if (REG32(ADC_CR) & ADC_CR_ADEN) {
        REG32(ADC_CR) |= ADC_CR_ADDIS;
        uint32_t timeout = 10000;
        while ((REG32(ADC_CR) & ADC_CR_ADEN) && timeout--)
            delay_cycles(10);
    }
    REG32(ADC_ISR) = 0xFFFF;
    REG32(ADC_CCR) &= ~(ADC_CCR_VREFEN | ADC_CCR_TSEN);
    delay_ms(1);
}

static void __attribute__((noinline)) adc_init(void) {
    // Enable ADC clock
    REG32(RCC_APBENR2) |= RCC_APBENR2_ADCEN;
    delay_ms(1);

    // Force disable for clean state
    adc_force_disable();

    // Configure ADC pin as analog (MODER = 11)
    // Enable GPIO clock for the ADC pin's port
    REG32(RCC_IOPENR) |= (1U << ADC_GPIO_PORT_IDX);
    delay_cycles(1000);

    volatile uint32_t *moder = (volatile uint32_t*)(ADC_GPIO_BASE + GPIO_MODER_OFFSET);
    uint32_t moder_val = *moder;
    moder_val &= ~(3U << (ADC_GPIO_PIN * 2));
    moder_val |= (3U << (ADC_GPIO_PIN * 2));  // Analog mode
    *moder = moder_val;

    // Calibrate ADC (must be disabled)
    REG32(ADC_CR) = ADC_CR_ADCAL;
    uint32_t timeout = 10000;
    while ((REG32(ADC_CR) & ADC_CR_ADCAL) && timeout--)
        delay_cycles(100);
    delay_ms(1);

    // Configure ADC
#if ADC_CONTINUOUS
    // 12-bit, continuous, right-aligned, overwrite DR on overrun
    REG32(ADC_CFGR1) = ADC_CFGR1_CONT | ADC_CFGR1_OVRMOD;
#else
    REG32(ADC_CFGR1) = 0;  // 12-bit, single-shot, right-aligned
#endif
    REG32(ADC_CFGR2) = 0;           // Async clock mode
    REG32(ADC_SMPR) = 0x07;         // 239.5 cycles sampling time

    // Select channel
    REG32(ADC_CHSELR) = (1 << ADC_CHANNEL);

    // Enable ADC
    REG32(ADC_ISR) = ADC_ISR_ADRDY;
    REG32(ADC_CR) = ADC_CR_ADEN;

    // Wait for ADC to be ready (ADRDY flag set by hardware)
    timeout = 10000;
    while (!(REG32(ADC_ISR) & ADC_ISR_ADRDY) && timeout--)
        delay_cycles(100);
    delay_ms(1);

    // Start conversions
    REG32(ADC_CR) |= ADC_CR_ADSTART;

    // Wait for first conversion to complete before enabling timer
    timeout = 100000;
    while (!(REG32(ADC_ISR) & ADC_ISR_EOC) && timeout--)
        delay_cycles(10);

    // Read and discard first result to clear EOC
    (void)(REG32(ADC_DR));
}

static inline uint16_t adc_read(void) {
    // Clear overrun flag if set (continuous mode generates overruns between reads)
    if (REG32(ADC_ISR) & ADC_ISR_OVR)
        REG32(ADC_ISR) = ADC_ISR_OVR;

    // Wait for End of Conversion
    uint32_t timeout = 100000;
    while (!(REG32(ADC_ISR) & ADC_ISR_EOC) && timeout--)
        delay_cycles(10);
    uint16_t val = REG32(ADC_DR) & 0x0FFF;

#if !ADC_CONTINUOUS
    // In single-shot mode, start next conversion for the next read
    REG32(ADC_CR) |= ADC_CR_ADSTART;
#endif

    return val;
}

// =============================================================================
// GPIO Output Helpers
// =============================================================================

static inline void gpio_set(uint32_t gpio_base, uint32_t pin, uint32_t active_high) {
    volatile uint32_t *bsrr = (volatile uint32_t*)(gpio_base + GPIO_BSRR_OFFSET);
    if (active_high) {
        *bsrr = (1U << pin);             // Set pin HIGH
    } else {
        *bsrr = (1U << (pin + 16));      // Set pin LOW
    }
}

static inline void gpio_clear(uint32_t gpio_base, uint32_t pin, uint32_t active_high) {
    volatile uint32_t *bsrr = (volatile uint32_t*)(gpio_base + GPIO_BSRR_OFFSET);
    if (active_high) {
        *bsrr = (1U << (pin + 16));      // Set pin LOW (inactive)
    } else {
        *bsrr = (1U << pin);             // Set pin HIGH (inactive)
    }
}

// =============================================================================
// TIM3 Interrupt Handler
// =============================================================================

void TIM3_IRQHandler(void) __attribute__((interrupt, used));
void TIM3_IRQHandler(void) {
    // Clear interrupt flag
    REG32(TIM3_SR) = ~TIM_SR_UIF;

    // Kick watchdog
    iwdg_kick();

    // Read ADC value
    uint16_t adc_val = adc_read();
    adc_last_value = adc_val;
    adc_isr_count++;

    // Determine range and set outputs
    int in_high = (adc_val >= HIGH_RANGE_MIN && adc_val <= HIGH_RANGE_MAX);
    int in_mid  = (adc_val >= MID_RANGE_MIN  && adc_val <= MID_RANGE_MAX);
    int in_low  = (adc_val >= LOW_RANGE_MIN  && adc_val <= LOW_RANGE_MAX);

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
    REG32(RCC_APBENR1) |= RCC_APBENR1_TIM3EN;
    for (volatile int i = 0; i < 100; i++);

    // PSC = (SYSCLK_HZ / 1000) - 1 -> 1kHz tick rate
    // ARR = 99 -> 100ms period
    REG32(TIM3_PSC) = (SYSCLK_HZ / 1000) - 1;
    REG32(TIM3_ARR) = 99;

    // Generate update event to load shadow registers
    REG32(TIM3_EGR) = TIM_EGR_UG;
    REG32(TIM3_SR) = 0;
    REG32(TIM3_CNT) = 0;

    // Enable update interrupt
    REG32(TIM3_DIER) = TIM_DIER_UIE;

    // Setup RAM vector table
    uint32_t *current_vectors = (uint32_t *)REG32(SCB_VTOR);
    for (int i = 0; i < 48; i++) {
        ram_vector_table[i] = current_vectors[i];
    }
    ram_vector_table[16 + TIM3_IRQn] = (uint32_t)TIM3_IRQHandler;
    REG32(SCB_VTOR) = (uint32_t)ram_vector_table;

    // Enable TIM3 interrupt in NVIC
    REG32(NVIC_ISER) = (1U << TIM3_IRQn);

    // Start timer
    REG32(TIM3_CR1) = TIM_CR1_CEN;
}

// =============================================================================
// Main Entry Point
// =============================================================================

__attribute__((naked, noreturn, section(".text.entry")))
void shellcode_entry(void) {
    __asm__ volatile (
        "ldr r0, =0x20001000\n"
        "mov sp, r0\n"
        "bl shellcode_main\n"
        "1: b 1b\n"
        ::: "r0"
    );
}

__attribute__((noreturn))
void shellcode_main(void) {
    // Enable GPIO clocks for all output ports
    uint32_t rcc_iopenr = REG32(RCC_IOPENR);
    rcc_iopenr |= (1U << OUTPUT_HIGH_CLOCK_BIT);
    rcc_iopenr |= (1U << OUTPUT_MID_CLOCK_BIT);
#if HAS_LOW_RANGE_GPIO
    rcc_iopenr |= (1U << OUTPUT_LOW_CLOCK_BIT);
#endif
    REG32(RCC_IOPENR) = rcc_iopenr;
    for (volatile int i = 0; i < 1000; i++);

    // Configure HIGH_RANGE output pin (MODER = 01 for output)
    volatile uint32_t *moder;
    uint32_t moder_val;

    moder = (volatile uint32_t*)(OUTPUT_HIGH_GPIO_BASE + GPIO_MODER_OFFSET);
    moder_val = *moder;
    moder_val &= ~(3U << (OUTPUT_HIGH_PIN * 2));
    moder_val |= (1U << (OUTPUT_HIGH_PIN * 2));
    *moder = moder_val;

    // Configure MID_RANGE output pin
    moder = (volatile uint32_t*)(OUTPUT_MID_GPIO_BASE + GPIO_MODER_OFFSET);
    moder_val = *moder;
    moder_val &= ~(3U << (OUTPUT_MID_PIN * 2));
    moder_val |= (1U << (OUTPUT_MID_PIN * 2));
    *moder = moder_val;

#if HAS_LOW_RANGE_GPIO
    // Configure LOW_RANGE output pin
    moder = (volatile uint32_t*)(OUTPUT_LOW_GPIO_BASE + GPIO_MODER_OFFSET);
    moder_val = *moder;
    moder_val &= ~(3U << (OUTPUT_LOW_PIN * 2));
    moder_val |= (1U << (OUTPUT_LOW_PIN * 2));
    *moder = moder_val;
#endif

    // Initialize all outputs to inactive state
    gpio_clear(OUTPUT_HIGH_GPIO_BASE, OUTPUT_HIGH_PIN, OUTPUT_HIGH_ACTIVE);
    gpio_clear(OUTPUT_MID_GPIO_BASE, OUTPUT_MID_PIN, OUTPUT_MID_ACTIVE);
#if HAS_LOW_RANGE_GPIO
    gpio_clear(OUTPUT_LOW_GPIO_BASE, OUTPUT_LOW_PIN, OUTPUT_LOW_ACTIVE);
#endif

    // Initialize ADC
    adc_init();

    // Initialize timer for 100ms interrupts
    timer_init_100ms();

    // Main loop: sleep and wait for interrupts
    while (1) {
        __asm__ volatile ("wfi");
    }

    while (1) {
        __asm__ volatile ("nop");
    }
}
