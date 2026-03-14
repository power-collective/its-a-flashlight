
/* Linker script for ADC monitor shellcode */

MEMORY
{
    RAM (rwx) : ORIGIN = 0x20000A00, LENGTH = 3K
}

SECTIONS
{
    .text : {
        *(.text.entry)
        *(.text*)
        *(.rodata*)
    } > RAM

    .data : {
        *(.data*)
    } > RAM

    .bss : {
        *(.bss*)
        *(COMMON)
    } > RAM

    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.ARM.extab*)
    }
}

ENTRY(shellcode_entry)
