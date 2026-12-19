ENTRY(_start)

KERNEL_VA_PA_OFF = 0x40000000;

SECTIONS
{
    /* OpenSBI 跳轉實體位址入口：純 PIC 匯編開通 Sv32 後跳入高半核 */
    . = 0x80400000;
    .text.boot ALIGN(4K) : AT(0x80400000) {
        KEEP(*(.text.boot))
        . = ALIGN(4K);
    }

    /* 進入 3G/1G 高半核虛擬位址空間 (0xC040_1000+)，LMA 緊接實體頁 */
    . = . + KERNEL_VA_PA_OFF;
    _kernel_virt_start = .;

    .text ALIGN(4K) : AT(ADDR(.text) - KERNEL_VA_PA_OFF) {
        *(.text .text.*)
    }

    .rodata ALIGN(4K) : AT(ADDR(.rodata) - KERNEL_VA_PA_OFF) {
        *(.rodata .rodata.*)
    }

    .data ALIGN(4K) : AT(ADDR(.data) - KERNEL_VA_PA_OFF) {
        *(.data .data.*)
    }

    .bss ALIGN(4K) (NOLOAD) : AT(ADDR(.bss) - KERNEL_VA_PA_OFF) {
        __bss_start = .;
        *(.bss.boot)
        *(COMMON)
        *(.bss .bss.*)
        . = ALIGN(4K);
        __bss_end = .;
    }

    _kernel_virt_end = .;
    __bss_start_pa = __bss_start - KERNEL_VA_PA_OFF;
    __bss_end_pa   = __bss_end   - KERNEL_VA_PA_OFF;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
    }
}
