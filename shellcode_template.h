/*
 * PY32F030 Hardware Definitions for ADC Monitor Shellcode
 */

#ifndef SHELLCODE_TEMPLATE_H
#define SHELLCODE_TEMPLATE_H

#include <stdint.h>
#include "py32f0xx.h"

// =============================================================================
// Defines not in py32f0xx.h (or only available via CMSIS struct access)
// =============================================================================

// Note: PY32F003 has no ADC_CR_ADDIS or ADC_ISR_ADRDY bits
// (those are STM32 patterns). To disable ADC, clear ADEN directly.

// IWDG Key Values (not in py32f0xx.h)
#define IWDG_KEY_RELOAD     0xAAAAU  // Reload counter (kick watchdog)
#define IWDG_KEY_ENABLE     0xCCCCU  // Enable watchdog
#define IWDG_KEY_WRITE      0x5555U  // Enable PR/RLR write access

// IWDG Prescaler Values
#define IWDG_PRESCALER_256  0x06U    // Divide by 256 (max)

// FLASH wait states (py32f0xx.h only has FLASH_ACR_LATENCY as a generic mask)
#define FLASH_ACR_LATENCY_0  0x00  // 0 wait states (up to 24 MHz)
#define FLASH_ACR_LATENCY_1  0x01  // 1 wait state (24-48 MHz)

// AIRCR key value (py32f0xx.h has the mask but not the magic number)
#define AIRCR_VECTKEY       0x05FA0000U
#define AIRCR_SYSRESETREQ   0x00000004U

// HSI factory calibration trim value address (OTP)
#define HSI_TRIM_24MHZ_ADDR  0x1FFF0F10U

// HSI_FS field value for 24MHz (bit 15 set = 0x8000)
#define RCC_ICSCR_HSI_FS_24MHZ  (0x4UL << RCC_ICSCR_HSI_FS_Pos)

// SRAM layout
#define SRAM_SIZE       0x00002000U  // 8KB
#define SRAM_TOP        (SRAM_BASE + SRAM_SIZE)

// =============================================================================
// Register Access Macro
// =============================================================================

#define REG32(addr) (*(volatile uint32_t*)(addr))

#endif /* SHELLCODE_TEMPLATE_H */
