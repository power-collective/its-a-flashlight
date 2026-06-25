
/* Linker script for ADC monitor shellcode */

MEMORY
{
    /* Image (text+data+bss) lives here; the stack grows down from 0x20002000.
       3.5K ends at 0x20001800, leaving ~2K of stack headroom for this
       ISR + main-loop firmware (no deep recursion). Bumped from 3K to fit
       strobe mode. */
    RAM (rwx) : ORIGIN = 0x20000A00, LENGTH = 3584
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
