/*
 * ADC Monitor with DMA Ring Buffer, Multi-Channel Scan, and GPIO Range Output
 *
 * Features:
 * - ADC scans multiple channels in sequence (configurable CHSELR bitmask)
 * - DMA transfers ADC results directly into a 128-sample ring buffer
 *   (128*u16 = 256B RAM) with zero CPU involvement
 * - TIM3 ISR (10Hz) reads DMA position and samples buffer for GPIO range output
 * - Supports internal VREFINT (CH11) for VCC derivation
 * - ADC runs continuous scan; DMA circular mode wraps the buffer automatically
 * - WFI sleep between interrupts for power savings (only TIM3 wakes CPU)
 *
 * Ring buffer layout (with N channels per scan group):
 *   adc_buffer[0..N-1]     = first scan (channels in ascending order)
 *   adc_buffer[N..2N-1]    = second scan
 *   ...wraps at 128 samples (DMA circular mode)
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

// DMA write position snapshot (written by TIM3 ISR for SWD visibility)
volatile uint16_t adc_buffer_index = 0;

// State for GPIO range output (readable via SWD)
volatile uint16_t adc_last_value = 0;
volatile uint32_t adc_isr_count = 0;
volatile uint8_t adc_range_state = 0; // 0=none, 1=low, 2=mid, 3=high
volatile uint32_t adc_wedge_count = 0;    // consecutive recovery attempts in the current wedge episode (0 = healthy)
volatile uint32_t adc_recovery_count = 0; // wedge episodes successfully recovered (attempt held for a full tick)

// Deep sleep state (readable via SWD)
volatile uint8_t sleep_requested = 0;  // 1 = main loop should enter stop mode
volatile uint8_t sleep_state = 0;      // 0=active, 1=sleeping (for SWD host)
#if DEEP_SLEEP_TIMEOUT_TICKS > 0
volatile uint8_t sleep_prev_range = 0;    // last range seen by the inactivity timer
volatile uint32_t inactivity_ticks = 0;   // ticks since last switch movement
#endif

#if DEEP_SLEEP_BATTERY_MV > 0
volatile uint8_t vrefint_low_count = 0; // consecutive low-battery readings
#endif

// Indicator LED state (breathing finder/heartbeat on the unused TIM1 channel)
#if HAS_INDICATOR
volatile uint8_t indicator_lut_index = 0;     // current position in triangle LUT
volatile uint8_t indicator_lut_counter = 0;   // prescaler countdown (period = INDICATOR_PRESCALE ticks)
volatile uint8_t indicator_lut_skip = 1;      // LUT indices stepped per advance (battery urgency)
#endif

// Strobe mode state (readable via SWD)
#if STROBE_MODE
// Gesture recognizer for LOW->MID->LOW->MID ("off/on twice"). gesture_step
// counts matched transitions (0..4); gesture_ticks is the countdown of the
// 3-second window. strobe_active is the latched mode toggled by a full gesture.
volatile uint8_t strobe_active = 0;       // 1 = 12Hz strobe running on range output
volatile uint8_t gesture_step = 0;        // transitions matched so far (0..4)
volatile uint8_t gesture_ticks = 0;       // window countdown (TIM3 ticks remaining)
volatile uint8_t gesture_prev_state = 0;  // adc_range_state from the previous tick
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

    // Pulse the ADC peripheral reset. The PY32 ADC's DMA-request logic does
    // not survive a disable + clock-gate cycle (post-wake it converts but
    // never issues DMA requests; DR overruns and the ring buffer goes stale).
    // Clearing OVR, toggling CFGR1.DMAEN, or a full ADEN cycle won't unwedge
    // it — only an RCC reset restores cold-boot behavior.
    RCC->APBRSTR2 |= RCC_APBRSTR2_ADCRST;
    delay_cycles(10);
    RCC->APBRSTR2 &= ~RCC_APBRSTR2_ADCRST;
    delay_cycles(10);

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

    // Enable DMA clock and configure DMA1_Channel1 for ADC circular transfer
    RCC->AHBENR |= RCC_AHBENR_DMAEN;

    // Pulse the DMA block reset as well. The wedge can also latch on the DMA
    // side of the ADC request/EOT handshake: once it does, the ADC converts
    // but never issues a single DMA request again (CNDTR parks at full count,
    // OVR relatches within one scan group), and the ADCRST pulse above cannot
    // clear it — recovery then re-runs every TIM3 tick forever. Verified live
    // over SWD: with the recovery loop spinning for hours, one DMARST pulse
    // unwedged it instantly. Only DMA channel 1 is used, so resetting the
    // whole block is safe here.
    RCC->AHBRSTR |= RCC_AHBRSTR_DMARST;
    delay_cycles(10);
    RCC->AHBRSTR &= ~RCC_AHBRSTR_DMARST;
    delay_cycles(10);

    DMA1_Channel1->CCR = 0;  // Disable channel for configuration
    DMA1_Channel1->CPAR = (uint32_t)&ADC1->DR;
    DMA1_Channel1->CMAR = (uint32_t)adc_buffer;
    DMA1_Channel1->CNDTR = ADC_BUFFER_SIZE;
    // 16-bit peripheral & memory, memory increment, circular mode
    DMA1_Channel1->CCR = DMA_CCR_MSIZE_0 | DMA_CCR_PSIZE_0
                       | DMA_CCR_MINC | DMA_CCR_CIRC;
    DMA1_Channel1->CCR |= DMA_CCR_EN;  // Enable DMA channel

    // Configure ADC:
    // - Continuous mode: auto-restarts scan sequence after all channels done
    // - DMAEN: issue DMA request on each EOC (DMA reads DR automatically)
    // - DMACFG: circular DMA mode (keep issuing requests after full transfer)
    // - OVRMOD: if overrun occurs, DR gets latest value
    ADC1->CFGR1 = ADC_CFGR1_CONT | ADC_CFGR1_DMAEN | ADC_CFGR1_DMACFG
                 | ADC_CFGR1_OVRMOD;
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
    // Start continuous conversions. DMA handles data transfer — no interrupt needed.
    ADC1->CR |= ADC_CR_ADSTART;
}

// =============================================================================
// TIM1 PWM Configuration (PB3 = CH2 AF1, PA11 = CH4 AF2)
// =============================================================================

#if PWM_MODE

static void __attribute__((noinline)) tim1_pwm_init(void) {
    // Enable TIM1 clock (APB2)
    RCC->APBENR2 |= RCC_APBENR2_TIM1EN;
    for (volatile int i = 0; i < 100; i++);

    // Configure PB3 as AF1 (TIM1_CH2)
    // MODER[7:6] = 10 (alternate function)
    {
        GPIO_TypeDef *gpiob = GPIOB;
        uint32_t moder = gpiob->MODER;
        moder &= ~(3U << (3 * 2));
        moder |= (2U << (3 * 2));
        gpiob->MODER = moder;
        // AFRL AFSEL3[15:12] = 1 (AF1)
        uint32_t afrl = gpiob->AFR[0];
        afrl &= ~(0xFU << (3 * 4));
        afrl |= (1U << (3 * 4));
        gpiob->AFR[0] = afrl;
    }

    // Configure PA11 as AF2 (TIM1_CH4)
    // MODER[23:22] = 10 (alternate function)
    {
        GPIO_TypeDef *gpioa = GPIOA;
        uint32_t moder = gpioa->MODER;
        moder &= ~(3U << (11 * 2));
        moder |= (2U << (11 * 2));
        gpioa->MODER = moder;
        // AFRH AFSEL11[15:12] = 2 (AF2)
        uint32_t afrh = gpioa->AFR[1];
        afrh &= ~(0xFU << ((11 - 8) * 4));
        afrh |= (2U << ((11 - 8) * 4));
        gpioa->AFR[1] = afrh;
    }

    // TIM1 configuration: PSC, ARR
    TIM1->PSC = PWM_PSC;
    TIM1->ARR = PWM_ARR;

    // CH2: PWM mode 1 (OC2M = 110), preload enable (OC2PE = 1)
    uint32_t ccmr1 = TIM1->CCMR1;
    ccmr1 &= ~(TIM_CCMR1_OC2M | TIM_CCMR1_OC2PE);
    ccmr1 |= (0x6U << TIM_CCMR1_OC2M_Pos) | TIM_CCMR1_OC2PE;
    TIM1->CCMR1 = ccmr1;

    // CH4: PWM mode 1 (OC4M = 110), preload enable (OC4PE = 1)
    uint32_t ccmr2 = TIM1->CCMR2;
    ccmr2 &= ~(TIM_CCMR2_OC4M | TIM_CCMR2_OC4PE);
    ccmr2 |= (0x6U << TIM_CCMR2_OC4M_Pos) | TIM_CCMR2_OC4PE;
    TIM1->CCMR2 = ccmr2;

    // Initial duty: 0% on both channels
    TIM1->CCR2 = PWM_CCR_OFF;
    TIM1->CCR4 = PWM_CCR_OFF;

    // CCER: enable CH2 and CH4, inverted polarity (CC2P=1, CC4P=1)
    // Inverted: higher CCR = more time with pin LOW = more pFET conduction
    uint32_t ccer = TIM1->CCER;
    ccer |= TIM_CCER_CC2E | TIM_CCER_CC2P;   // CH2 enable, inverted
    ccer |= TIM_CCER_CC4E | TIM_CCER_CC4P;   // CH4 enable, inverted
    TIM1->CCER = ccer;

    // BDTR: MOE = 1 (main output enable, required for TIM1)
    TIM1->BDTR |= TIM_BDTR_MOE;

    // CR1: ARPE (auto-reload preload), CEN (counter enable)
    TIM1->CR1 |= TIM_CR1_ARPE | TIM_CR1_CEN;

    // Force update event to load shadow registers
    TIM1->EGR = TIM_EGR_UG;
}

#endif /* PWM_MODE */

// =============================================================================
// Indicator LED (breathing finder/heartbeat on the unused TIM1 channel)
// =============================================================================
// The range output owns TIM1_CH2 (PB3). The indicator drives the other channel
// (CH4 / PA11). TIM1 itself is already clocked, configured and running from
// tim1_pwm_init(); here we only set up the indicator's own channel + pin.

#if HAS_INDICATOR

static void __attribute__((noinline)) indicator_init(void) {
    // Configure indicator pin as alternate function for its TIM1 channel.
#if INDICATOR_TIM1_CHANNEL == 4
    // PA11 = TIM1_CH4, AF2
    {
        GPIO_TypeDef *gpio = GPIOA;
        uint32_t moder = gpio->MODER;
        moder &= ~(3U << (INDICATOR_PIN_NUM * 2));
        moder |= (2U << (INDICATOR_PIN_NUM * 2));  // AF mode
        gpio->MODER = moder;
        uint32_t afrh = gpio->AFR[1];
        afrh &= ~(0xFU << ((INDICATOR_PIN_NUM - 8) * 4));
        afrh |= ((uint32_t)INDICATOR_AF_NUM << ((INDICATOR_PIN_NUM - 8) * 4));
        gpio->AFR[1] = afrh;
    }

    // CH4: PWM mode 1 (OC4M = 110), preload enable
    uint32_t ccmr2 = TIM1->CCMR2;
    ccmr2 &= ~(TIM_CCMR2_OC4M | TIM_CCMR2_OC4PE);
    ccmr2 |= (0x6U << TIM_CCMR2_OC4M_Pos) | TIM_CCMR2_OC4PE;
    TIM1->CCMR2 = ccmr2;

    TIM1->CCR4 = 0;  // start dark

    uint32_t ccer = TIM1->CCER;
    ccer |= TIM_CCER_CC4E;
#if INDICATOR_ACTIVE_LOW
    ccer |= TIM_CCER_CC4P;   // inverted polarity for pFET gate
#else
    ccer &= ~TIM_CCER_CC4P;
#endif
    TIM1->CCER = ccer;
#endif /* INDICATOR_TIM1_CHANNEL == 4 */

    // Reload shadow registers (MOE/CEN already set by tim1_pwm_init).
    TIM1->EGR = TIM_EGR_UG;
}

static inline void indicator_set_duty(uint16_t duty) {
#if INDICATOR_TIM1_CHANNEL == 4
    TIM1->CCR4 = duty;
#endif
}

// Drive the indicator solid-on as a plain push-pull GPIO output. Used before
// deep sleep, where TIM1 is stopped and can't run the PWM breathe. The pin
// idles in its "on" level (active-low pulls low / active-high drives high).
static void __attribute__((noinline)) indicator_solid_on_gpio(void) {
    GPIO_TypeDef *gpio = (GPIO_TypeDef *)INDICATOR_GPIO_BASE;
    // Drive the on-level first so there is no glitch when MODER switches.
#if INDICATOR_ACTIVE_LOW
    gpio->BSRR = (1U << (INDICATOR_PIN_NUM + 16));  // pin LOW = LED on
#else
    gpio->BSRR = (1U << INDICATOR_PIN_NUM);         // pin HIGH = LED on
#endif
    uint32_t moder = gpio->MODER;
    moder &= ~(3U << (INDICATOR_PIN_NUM * 2));
    moder |= (1U << (INDICATOR_PIN_NUM * 2));  // general-purpose output
    gpio->MODER = moder;
}

#endif /* HAS_INDICATOR */

// =============================================================================
// Strobe Mode (12Hz / 50% on the range-output channel, TIM1 CH2 / PB3)
// =============================================================================
// Triggered by a LOW->MID->LOW->MID switch gesture. Strobe is generated in
// hardware by retuning TIM1's timebase from 1kHz to 12Hz; the range output's
// CCR2 is parked at 50% duty so the channel produces a clean 12Hz square wave.
// TIM1 CH4 (the breathing indicator) shares this timebase, so its duty is
// rescaled to the new ARR to preserve apparent brightness while strobing.

#if STROBE_MODE && PWM_MODE

// Rescale a 0..PWM_ARR duty value to the strobe timebase (0..STROBE_ARR), so
// the indicator keeps the same brightness fraction when TIM1's ARR changes.
// Cortex-M0+ has no hardware divide and this is a -nostdlib build (no
// __aeabi_uidiv), so the exact ratio (STROBE_ARR+1)/(PWM_ARR+1) = 833/1000 is
// done as a multiply + shift: 853/1024 = 0.8330, matching 0.833 to <0.1%
// (max 1 CCR-unit error across 0..999). Update the 853 constant if the ARR
// values change.
static inline uint16_t strobe_scale_indicator(uint16_t duty_1khz) {
    return (uint16_t)(((uint32_t)duty_1khz * 853U) >> 10);
}

// Enter (on=1) or leave (on=0) strobe mode by retuning TIM1's timebase.
// Preload (ARPE/OCxPE) is already enabled, so we write PSC/ARR/CCRx then force
// an update event (EGR=UG) to load the shadow registers atomically at the next
// cycle boundary. On exit, CCR2 is parked OFF; the TIM3 ISR reloads it from the
// live range state on its next tick. CH4 (indicator) keeps the same brightness
// fraction across the ARR change.
static void __attribute__((noinline)) strobe_set(int on) {
    uint16_t lut = indicator_lut[indicator_lut_index];
    TIM1->PSC = on ? STROBE_PSC : PWM_PSC;
    TIM1->ARR = on ? STROBE_ARR : PWM_ARR;
    TIM1->CCR2 = on ? STROBE_CCR : PWM_CCR_OFF;
#if HAS_INDICATOR && INDICATOR_TIM1_CHANNEL == 4
    TIM1->CCR4 = on ? strobe_scale_indicator(lut) : lut;
#endif
    TIM1->EGR = TIM_EGR_UG;
    strobe_active = (uint8_t)(on ? 1 : 0);
}

// Feed one tick of range state into the gesture recognizer. Returns 1 when a
// full LOW->MID->LOW->MID dwell sequence completes within the time window (the
// caller then toggles strobe). The window is armed on the first LOW dwell and
// expires after STROBE_GESTURE_WINDOW_TICKS, resetting the matcher.
//
// The physical switch order is LOW -> HIGH -> MID, so toggling it back and
// forth unavoidably transits HIGH. Only the LOW(1) and MID(2) *dwell* states
// drive the matcher; HIGH(3) and none(0) are pure transit -- they never
// advance, reset, or refresh the matcher (the window keeps counting down).
// gesture_prev_state tracks the last dwell acted on, so a LOW->HIGH->LOW bounce
// back to the same dwell is not counted as two dwells.
static inline int gesture_feed(uint8_t range_state) {
    // Tick down the active window; a timeout aborts a partial gesture.
    if (gesture_step > 0) {
        if (gesture_ticks == 0)
            gesture_step = 0;
        else
            gesture_ticks--;
    }

    // HIGH / none are transit states: ignore them entirely.
    if (range_state != 1 && range_state != 2)
        return 0;

    // Only react to a change to a *new* dwell state (LOW<->MID).
    if (range_state == gesture_prev_state)
        return 0;
    gesture_prev_state = range_state;

    // Expected alternation: L,M,L,M -> step 1,2,3,4 (odd step => expect MID).
    uint8_t want_mid = (gesture_step & 1U);
    if (!want_mid && range_state == 1) {        // expect LOW
        if (gesture_step == 0)
            gesture_ticks = STROBE_GESTURE_WINDOW_TICKS;  // arm window on 1st LOW
        gesture_step++;
    } else if (want_mid && range_state == 2) {  // expect MID
        gesture_step++;
        if (gesture_step >= 4) {                 // L->M->L->M complete
            gesture_step = 0;
            return 1;
        }
    } else if (range_state == 1) {
        // A LOW that breaks the pattern (e.g. M->L when a MID was expected):
        // restart, treating this LOW as the new step 1 so a fresh gesture that
        // begins mid-stream isn't dropped.
        gesture_step = 1;
        gesture_ticks = STROBE_GESTURE_WINDOW_TICKS;
    } else {
        // MID when a LOW was expected: not a valid start, drop partial match.
        gesture_step = 0;
    }
    return 0;
}

#endif /* STROBE_MODE && PWM_MODE */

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
// TIM3 Interrupt Handler (10Hz) - GPIO range output from ring buffer
// =============================================================================

void TIM3_IRQHandler(void) __attribute__((interrupt, used));
void TIM3_IRQHandler(void) {
    // Clear interrupt flag
    TIM3->SR = ~TIM_SR_UIF;

    // Kick watchdog
    iwdg_kick();

    // Runtime recovery for the PY32 ADC DMA-request wedge (see adc_init).
    // Besides the disable/clock-gate trigger, the request logic can also die
    // spontaneously at a circular-reload boundary (CNDTR parks at full count,
    // conversions continue, OVR latches, ring buffer freezes). In healthy
    // operation DMA drains DR before the next EOC so OVR never sets; any OVR
    // means requests stopped. Full ADCRST + DMARST re-init is the only known
    // cure (ADCRST alone misses the DMA-side latch and this recovery then
    // fires every tick without effect) and costs a few ms once — TIM1 PWM
    // output is untouched.
    if (ADC1->ISR & ADC_ISR_OVR) {
        adc_force_disable();
        adc_init();
        adc_start();
        adc_wedge_count++;
    } else if (adc_wedge_count) {
        // OVR stayed clear for a full tick after a recovery attempt: the
        // un-wedge held. A wedge_count stuck >0 across ticks means recovery
        // is failing (the pre-DMARST failure mode).
        adc_recovery_count++;
        adc_wedge_count = 0;
    }

    // Read DMA's current position in the ring buffer.
    // CNDTR is an atomic hardware read — no lock needed.
    uint16_t adc_val = 0;
    uint16_t idx = 0, pos = 0;
    if (adc_isr_count > 0) {
        uint16_t cndtr = DMA1_Channel1->CNDTR;
        if (cndtr == 0) cndtr = ADC_BUFFER_SIZE;  // guard reload edge case
        idx = ADC_BUFFER_SIZE - cndtr;
        adc_buffer_index = idx;  // SWD visibility
        pos = idx % ADC_NUM_CHANNELS;

        // Look back to find most recent sample for the range-check channel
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

    uint8_t range_now = in_high ? 3 : (in_mid ? 2 : (in_low ? 1 : 0));
    adc_range_state = range_now;

#if DEEP_SLEEP_TIMEOUT_TICKS > 0
    // Inactivity timer: any switch movement restarts the sleep countdown, so
    // the light sleeps DEEP_SLEEP_TIMEOUT after the LAST interaction, not
    // after absolute uptime.
    if (range_now != sleep_prev_range) {
        sleep_prev_range = range_now;
        inactivity_ticks = 0;
    } else {
        inactivity_ticks++;
    }
#endif

#if STROBE_MODE && PWM_MODE
    // Off/on-twice gesture (LOW->MID->LOW->MID within the window) toggles strobe.
    if (gesture_feed(adc_range_state)) {
        strobe_set(!strobe_active);
    }
#endif

#if PWM_MODE
    // PWM mode: update TIM1 CH2 duty cycle based on switch position.
    // While strobing, TIM1 is retuned to 12Hz and CCR2 is held at the strobe
    // duty by strobe_enter(); leave it alone so normal range output stays
    // suspended until the gesture toggles strobe back off.
#if STROBE_MODE
    if (!strobe_active)
#endif
    {
        if (in_high) {
            TIM1->CCR2 = PWM_CCR_HIGH;
        } else if (in_mid) {
            TIM1->CCR2 = PWM_CCR_MID;
        } else {
            TIM1->CCR2 = PWM_CCR_OFF;
        }
    }
#else
    // GPIO bang mode: set/clear output pins directly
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
#endif /* PWM_MODE */

    // ---- Deep sleep trigger checks ----

#if DEEP_SLEEP_TIMEOUT_TICKS > 0
    if (inactivity_ticks >= DEEP_SLEEP_TIMEOUT_TICKS)
        sleep_requested = 1;
#endif

#if DEEP_SLEEP_BATTERY_MV > 0
    // VCC = 1.2V * 4095 / vrefint_raw
    // Low battery when vrefint_raw > 1.2 * 4095 / (BATTERY_MV / 1000.0)
    // = 4914000 / BATTERY_MV
    // Precomputed as DEEP_SLEEP_VREFINT_THRESHOLD in config header
    if (adc_isr_count > 1) {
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

    // ---- Indicator LED breathing (finder/heartbeat) ----
#if HAS_INDICATOR
    // Pick the breathe rate from battery level: faster as VCC drops.
    // 4x at "low", 2x at "warning", 1x otherwise. Thresholds of 0 are disabled.
#if INDICATOR_WARNING_VREFINT_THRESHOLD > 0 || INDICATOR_LOW_VREFINT_THRESHOLD > 0
    if (adc_isr_count > 1) {
        // VREFINT is the last channel in each ascending scan group.
        uint16_t ind_vref_offset =
            (pos > (ADC_NUM_CHANNELS - 1))
                ? (pos - (ADC_NUM_CHANNELS - 1))
                : (pos + ADC_NUM_CHANNELS - (ADC_NUM_CHANNELS - 1));
        uint16_t ind_vref_target =
            (idx + ADC_BUFFER_SIZE - ind_vref_offset) % ADC_BUFFER_SIZE;
        uint16_t ind_vref = adc_buffer[ind_vref_target];

        // Battery urgency is conveyed by LUT index-skip, not prescale division
        // (prescale can't go below 1, which clamps at the base rate for fast
        // base configs). Skip multiplies the breathe rate directly: the
        // effective cycle is LUT_SIZE/skip steps. Skips that don't divide 60
        // wrap cleanly but land on different samples each cycle.
#if INDICATOR_LOW_VREFINT_THRESHOLD > 0
        if (ind_vref > INDICATOR_LOW_VREFINT_THRESHOLD) {
            indicator_lut_skip = INDICATOR_SKIP_LOW;      // low battery
        } else
#endif
#if INDICATOR_WARNING_VREFINT_THRESHOLD > 0
        if (ind_vref > INDICATOR_WARNING_VREFINT_THRESHOLD) {
            indicator_lut_skip = INDICATOR_SKIP_WARNING;  // warning
        } else
#endif
        {
            indicator_lut_skip = 1;                       // normal
        }
    }
#endif /* battery-rate breathing */

    // Advance the gamma triangle LUT at the (battery-adjusted) prescaler rate.
    // While strobing, TIM1's ARR is the 12Hz value, so the raw LUT (0..PWM_ARR)
    // must be rescaled to keep the same brightness fraction.
#if STROBE_MODE && PWM_MODE && INDICATOR_TIM1_CHANNEL == 4
    if (strobe_active)
        indicator_set_duty(strobe_scale_indicator(indicator_lut[indicator_lut_index]));
    else
#endif
        indicator_set_duty(indicator_lut[indicator_lut_index]);
    if (++indicator_lut_counter >= INDICATOR_PRESCALE) {
        indicator_lut_counter = 0;
        indicator_lut_index += indicator_lut_skip;
        if (indicator_lut_index >= INDICATOR_LUT_SIZE)
            indicator_lut_index -= INDICATOR_LUT_SIZE;
    }
#endif /* HAS_INDICATOR */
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
    SCB->VTOR = (uint32_t)ram_vector_table;

    // Enable TIM3 interrupt in NVIC (ADC uses DMA, no interrupt needed)
    NVIC->ISER[0] = (1U << TIM3_IRQn);

    // Start timer (ADC+DMA free-run; TIM3 reads DMA position for GPIO + watchdog)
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

// Pin number -> EXTI IRQ line group (constant-folds for constant pins)
#define EXTI_IRQN_FOR_PIN(n) \
    ((n) <= 1 ? EXTI0_1_IRQn : (n) <= 3 ? EXTI2_3_IRQn : EXTI4_15_IRQn)

// EXTICR field layout: register index pin/4; each pin uses 8 bits within the
// register, of which the low 2 are the port selector (0=A, 1=B, 2=F).
#define EXTICR_IDX(pin)     ((pin) / 4)
#define EXTICR_SHIFT(pin)   (((pin) % 4) * 8)
#define EXTICR_MASK(pin)    (0x3U << EXTICR_SHIFT(pin))

#define WAKE_EXTI_IRQn      EXTI_IRQN_FOR_PIN(WAKE_PIN_NUM)
#define WAKE_EXTICR_IDX     EXTICR_IDX(WAKE_PIN_NUM)
#define WAKE_EXTICR_SHIFT   EXTICR_SHIFT(WAKE_PIN_NUM)
#define WAKE_EXTICR_MASK    EXTICR_MASK(WAKE_PIN_NUM)

// Minimal EXTI ISR - just clears the pending bit to allow WFI to return
#if HAS_CHG_WAKE
// Charger ~CHG wake sources (open-drain outputs with external pull-ups,
// pulled LOW while charging). Attaching bus power (programmer / USB) starts
// a charge cycle, so a falling edge on either line wakes the board from stop.
// The ~CHG dip can be brief (1-5s, sometimes less), which made it useless as
// a polled VIN detect -- but EXTI edge detection is asynchronous hardware and
// latches even sub-microsecond pulses.
#define CHG_A_EXTI_BIT      (1U << CHG_WAKE_A_PIN_NUM)
#define CHG_B_EXTI_BIT      (1U << CHG_WAKE_B_PIN_NUM)

#define CHG_A_EXTI_IRQn     EXTI_IRQN_FOR_PIN(CHG_WAKE_A_PIN_NUM)
#define CHG_B_EXTI_IRQn     EXTI_IRQN_FOR_PIN(CHG_WAKE_B_PIN_NUM)

#define ALL_WAKE_EXTI_BITS  (WAKE_EXTI_BIT | CHG_A_EXTI_BIT | CHG_B_EXTI_BIT)
#else
#define ALL_WAKE_EXTI_BITS  WAKE_EXTI_BIT
#endif /* HAS_CHG_WAKE */

void Wake_EXTI_IRQHandler(void) __attribute__((interrupt, used));
void Wake_EXTI_IRQHandler(void) { EXTI->PR = ALL_WAKE_EXTI_BITS; }

#if HAS_CHG_WAKE
// Arm one ~CHG line: digital input (external pull-up holds it high), EXTI
// falling edge, unmask. EXTICR port selector is 2 bits: 0=A, 1=B, 2=F.
static void __attribute__((noinline)) chg_wake_arm(uint32_t gpio_base,
                                                   uint32_t pin,
                                                   uint32_t exticr_val,
                                                   uint32_t clock_bit) {
    RCC->IOPENR |= (1U << clock_bit);
    delay_cycles(10);
    GPIO_TypeDef *g = (GPIO_TypeDef *)gpio_base;
    uint32_t moder = g->MODER;
    moder &= ~(3U << (pin * 2));    // input mode
    g->MODER = moder;
    EXTI->EXTICR[EXTICR_IDX(pin)] =
        (EXTI->EXTICR[EXTICR_IDX(pin)] & ~EXTICR_MASK(pin)) |
        (exticr_val << EXTICR_SHIFT(pin));
    EXTI->FTSR |= (1U << pin);      // ~CHG falls when charging starts
    EXTI->RTSR &= ~(1U << pin);
    EXTI->IMR |= (1U << pin);
}

static void __attribute__((noinline)) chg_wake_disarm(uint32_t gpio_base,
                                                      uint32_t pin) {
    EXTI->IMR &= ~(1U << pin);
    EXTI->FTSR &= ~(1U << pin);
    GPIO_TypeDef *g = (GPIO_TypeDef *)gpio_base;
    g->MODER |= (3U << (pin * 2));  // back to analog for lowest power
}
#endif /* HAS_CHG_WAKE */

static void __attribute__((noinline)) enter_deep_sleep(void) {
    // -- 1. Stop peripherals --
    // Stop ADC and DMA
    adc_force_disable();
    DMA1_Channel1->CCR = 0;  // Disable DMA channel

    // Stop TIM3
    TIM3->CR1 = 0;
    TIM3->DIER = 0;
    TIM3->SR = 0;

    // Disable TIM3 interrupt in NVIC and clear any pending flags.
    // A pending interrupt (even if disabled) will wake WFI/stop mode.
    NVIC->ICER[0] = (1U << TIM3_IRQn);
    NVIC->ICPR[0] = (1U << TIM3_IRQn);

    // -- 2. Set outputs inactive --
#if PWM_MODE
    // Stop TIM1 PWM: zero duty, then disable
    TIM1->CCR2 = 0;
    TIM1->CCR4 = 0;
    TIM1->CR1 &= ~TIM_CR1_CEN;
    TIM1->BDTR &= ~TIM_BDTR_MOE;
#if HAS_INDICATOR
    // TIM1 is stopped and can't breathe in stop mode, so hold the indicator
    // solid-on as a plain GPIO output (finder LED while asleep, ~1mA).
    indicator_solid_on_gpio();
#endif
#else
    gpio_clear(OUTPUT_HIGH_GPIO_BASE, OUTPUT_HIGH_PIN, OUTPUT_HIGH_ACTIVE);
    gpio_clear(OUTPUT_MID_GPIO_BASE, OUTPUT_MID_PIN, OUTPUT_MID_ACTIVE);
#if HAS_LOW_RANGE_GPIO
    gpio_clear(OUTPUT_LOW_GPIO_BASE, OUTPUT_LOW_PIN, OUTPUT_LOW_ACTIVE);
#endif
#endif /* PWM_MODE */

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

#if HAS_CHG_WAKE
    // Arm charger ~CHG lines so attaching bus power wakes the board.
    chg_wake_arm(CHG_WAKE_A_GPIO_BASE, CHG_WAKE_A_PIN_NUM,
                 CHG_WAKE_A_EXTICR_VAL, CHG_WAKE_A_CLOCK_BIT);
    chg_wake_arm(CHG_WAKE_B_GPIO_BASE, CHG_WAKE_B_PIN_NUM,
                 CHG_WAKE_B_EXTICR_VAL, CHG_WAKE_B_CLOCK_BIT);
    ram_vector_table[16 + CHG_A_EXTI_IRQn] = (uint32_t)Wake_EXTI_IRQHandler;
    ram_vector_table[16 + CHG_B_EXTI_IRQn] = (uint32_t)Wake_EXTI_IRQHandler;
    NVIC->ISER[0] = (1U << WAKE_EXTI_IRQn) | (1U << CHG_A_EXTI_IRQn)
                  | (1U << CHG_B_EXTI_IRQn);
#else
    NVIC->ISER[0] = (1U << WAKE_EXTI_IRQn);
#endif

    // -- 5. Disable unused peripheral clocks --
    RCC->APBENR2 &= ~RCC_APBENR2_ADCEN;
#if PWM_MODE
    RCC->APBENR2 &= ~RCC_APBENR2_TIM1EN;
#endif
    RCC->APBENR1 &= ~RCC_APBENR1_TIM3EN;
    RCC->AHBENR &= ~RCC_AHBENR_DMAEN;

    // -- 6. Configure PWR for Stop Mode with Low Power Regulator --
    RCC->APBENR1 |= RCC_APBENR1_PWREN;
    delay_cycles(100);

    // Stop mode runs on the MAIN regulator, not the low-power one. With
    // LPR|VOS set (1.0V core + LP regulator) the chip never wakes from true
    // stop on this part — the EXTI edge fires but the core stays down until
    // power-on reset. (Under DBG_STOP the regulator never actually drops, so
    // debug testing masks this.) Plain stop costs somewhat more sleep current
    // but wakes reliably. Keep SRAM_RETV at default (0b111) for retention.
    // Do NOT re-enable without bench-testing a true-stop wake:
    // PWR->CR1 |= PWR_CR1_LPR | PWR_CR1_VOS;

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
#if HAS_CHG_WAKE
    chg_wake_disarm(CHG_WAKE_A_GPIO_BASE, CHG_WAKE_A_PIN_NUM);
    chg_wake_disarm(CHG_WAKE_B_GPIO_BASE, CHG_WAKE_B_PIN_NUM);
    NVIC->ICER[0] = (1U << WAKE_EXTI_IRQn) | (1U << CHG_A_EXTI_IRQn)
                  | (1U << CHG_B_EXTI_IRQn);
#else
    NVIC->ICER[0] = (1U << WAKE_EXTI_IRQn);
#endif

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

    // Re-init TIM3 (also re-enables NVIC for TIM3)
    timer_init_100ms();

#if PWM_MODE
    // Re-init TIM1 PWM (re-enables clock, configures pins, starts timer)
    tim1_pwm_init();
#if HAS_INDICATOR
    // Restore the indicator pin from solid-GPIO back to TIM1 PWM and restart
    // its breathing animation from the top.
    indicator_init();
    indicator_lut_index = 0;
    indicator_lut_counter = 0;
    indicator_lut_skip = 1;
#endif
#endif

    // Restart ADC conversions
    adc_start();

    // Reset sleep triggers for another cycle
    adc_isr_count = 0;
    sleep_requested = 0;
#if DEEP_SLEEP_TIMEOUT_TICKS > 0
    sleep_prev_range = 0;
    inactivity_ticks = 0;
#endif
#if DEEP_SLEEP_BATTERY_MV > 0
    vrefint_low_count = 0;
#endif
#if STROBE_MODE
    // tim1_pwm_init() above brought TIM1 back at 1kHz, so any strobe that was
    // active before sleep is gone with it. Clear the latch and gesture matcher
    // so the ISR resumes normal range output and a fresh gesture can re-arm.
    strobe_active = 0;
    gesture_step = 0;
    gesture_ticks = 0;
    gesture_prev_state = 0;
#endif
}

#endif /* DEEP_SLEEP_TIMEOUT_TICKS > 0 || DEEP_SLEEP_BATTERY_MV > 0 */

// =============================================================================
// Main Entry Point
// =============================================================================

__attribute__((naked, noreturn, section(".text.entry"))) void
shellcode_entry(void) {
    // Stack at the top of the 8KB SRAM (grows down). 0x20001800 left only
    // ~1KB above BSS end (~0x200013CC) and the RAM vector table (0x20001200),
    // so deep init / ISR nesting could overflow the stack into the vector
    // table and BSS, corrupting handler pointers. 0x20002000 (true SRAM top,
    // matching the loader's vector-table SP) gives ~3KB of headroom.
    // Ensure interrupts are globally enabled. When injected, the original
    // firmware's reset had already cleared PRIMASK; on a cold flash-boot we
    // reach here via the loader's copy stub and must not rely on that.
    __asm__ volatile("ldr r0, =0x20002000\n"
                     "mov sp, r0\n"
                     "cpsie i\n"
                     "bl shellcode_main\n"
                     "1: b 1b\n" ::
                         : "r0");
}

__attribute__((noreturn)) void shellcode_main(void) {
    // Kick watchdog immediately in case flash firmware enabled IWDG
    iwdg_kick();

    // Zero BSS manually - no C runtime to do it for us in shellcode.
    adc_buffer_index = 0;
    adc_last_value = 0;
    adc_isr_count = 0;
    adc_range_state = 0;
    adc_wedge_count = 0;
    adc_recovery_count = 0;
    sleep_requested = 0;
    sleep_state = 0;
#if DEEP_SLEEP_TIMEOUT_TICKS > 0
    sleep_prev_range = 0;
    inactivity_ticks = 0;
#endif
#if DEEP_SLEEP_BATTERY_MV > 0
    vrefint_low_count = 0;
#endif
#if HAS_INDICATOR
    indicator_lut_index = 0;
    indicator_lut_counter = 0;
    indicator_lut_skip = 1;
#endif
#if STROBE_MODE
    strobe_active = 0;
    gesture_step = 0;
    gesture_ticks = 0;
    gesture_prev_state = 0;
#endif
    for (int i = 0; i < ADC_BUFFER_SIZE; i++)
        adc_buffer[i] = 0;

    // Configure HSI to 24MHz using factory calibration
    configure_hsi_24mhz();

    // Enable GPIO clocks for output ports
    uint32_t rcc_iopenr = RCC->IOPENR;
#if PWM_MODE
    // PWM mode needs GPIOA (PA11) and GPIOB (PB3) clocks
    rcc_iopenr |= (1U << 0);  // GPIOA
    rcc_iopenr |= (1U << 1);  // GPIOB
#else
    rcc_iopenr |= (1U << OUTPUT_HIGH_CLOCK_BIT);
    rcc_iopenr |= (1U << OUTPUT_MID_CLOCK_BIT);
#if HAS_LOW_RANGE_GPIO
    rcc_iopenr |= (1U << OUTPUT_LOW_CLOCK_BIT);
#endif
#endif
    RCC->IOPENR = rcc_iopenr;
    for (volatile int i = 0; i < 1000; i++)
        ;

#if PWM_MODE
    // Initialize TIM1 PWM on PB3 (CH2) and PA11 (CH4)
    tim1_pwm_init();
#if HAS_INDICATOR
    // Set up the breathing indicator on the unused TIM1 channel (PA11/CH4)
    indicator_init();
#endif
#else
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
#endif /* PWM_MODE */

    // Initialize ADC (configures but doesn't start conversions yet)
    adc_init();

    // Initialize timer + vector table + NVIC (must be before ADC starts)
    timer_init_100ms();

    // Now safe to start ADC - vector table and NVIC are ready
    adc_start();

    // Main loop: sleep and wait for interrupts
    while (1) {
#if DEEP_SLEEP_TIMEOUT_TICKS > 0 || DEEP_SLEEP_BATTERY_MV > 0
        if (sleep_requested) {
            enter_deep_sleep();
            post_wake_resume();
            // Loop continues - firmware resumes normal operation
        }
#endif
        __asm__ volatile("wfi");
    }
}
