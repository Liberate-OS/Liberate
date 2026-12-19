ENTRY(_start)

PHDRS
{
    text    PT_LOAD FLAGS(5); /* R-X */
    rodata  PT_LOAD FLAGS(4); /* R-- */
    data    PT_LOAD FLAGS(6); /* RW- */
}

SECTIONS
{
    /* IBM Z LowCore 保留於 0x0000..0x2000；核心載入於 16 MiB 處以完全避開 LowCore 與 User-Mode 低位區間 */
    . = 0x0000000001000000;
    _kernel_phys_start = .;

    .text.boot ALIGN(4K) : {
        KEEP(*(.text.boot))
        . = ALIGN(4K);
    } :text

    .text ALIGN(4K) : {
        *(.text .text.*)
    } :text

    .rodata ALIGN(4K) : {
        *(.rodata .rodata.*)
    } :rodata

    .data ALIGN(4K) : {
        *(.data .data.*)
    } :data

    .bss ALIGN(4K) (NOLOAD) : {
        __bss_start = .;
        *(.bss.boot)
        *(COMMON)
        *(.bss .bss.*)
        . = ALIGN(4K);
        __bss_end = .;
    } :data

    _kernel_phys_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
    }
}
