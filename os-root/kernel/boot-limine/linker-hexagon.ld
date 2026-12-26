ENTRY(_start)

KERNEL_VA_PA_OFF = 0xC0000000;

SECTIONS
{
    /* QEMU -kernel 實體啟動入口 (PA 0x0010_0000)：安裝 Wired TLB 並開啟 SYSCFG.MMU */
    . = 0x00100000;
    .text.boot ALIGN(4K) : AT(0x00100000) {
        KEEP(*(.text.boot))
        . = ALIGN(4K);
    }

    /* 進入 3G/1G 高半核虛擬位址空間 (VA 0xC010_1000+)，LMA 緊接實體頁 */
    . = . + KERNEL_VA_PA_OFF;
    _kernel_virt_start = .;

    .text ALIGN(4K) : AT(ADDR(.text) - KERNEL_VA_PA_OFF) {
        . = ALIGN(1024);
        KEEP(*(.text.evb))
        *(.text .text.*)
    }

    .rodata ALIGN(4K) : AT(ADDR(.rodata) - KERNEL_VA_PA_OFF) {
        *(.rodata .rodata.* .srodata .srodata.*)
    }

    .data ALIGN(4K) : AT(ADDR(.data) - KERNEL_VA_PA_OFF) {
        *(.data .data.* .sdata .sdata.*)
    }

    .bss ALIGN(4K) (NOLOAD) : AT(ADDR(.bss) - KERNEL_VA_PA_OFF) {
        __bss_start = .;
        *(.bss.boot)
        *(COMMON)
        *(.bss .bss.* .sbss .sbss.*)
        . = ALIGN(4K);
        __bss_end = .;
    }

    _kernel_virt_end = .;
    __bss_start_pa = __bss_start - KERNEL_VA_PA_OFF;
    __bss_end_pa   = __bss_end   - KERNEL_VA_PA_OFF;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
