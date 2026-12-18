ENTRY(_start)

SECTIONS
{
    . = 0x40200000;
    __kernel_start = .;

    .text ALIGN(4096) : {
        __text_start = .;
        KEEP(*(.text.boot))
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    }

    .rodata ALIGN(4096) : {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(4096);
        __rodata_end = .;
    }

    .data ALIGN(4096) : {
        __data_start = .;
        *(.data .data.*)
        *(.got .got.*)
        . = ALIGN(4096);
        __data_end = .;
    }

    .bss ALIGN(4096) (NOLOAD) : {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __bss_end = .;
    }

    /* DMA用 非キャッシュ領域 (2MB) */
    .dma_uncached ALIGN(4096) (NOLOAD) : {
        __dma_start = .;
        *(.dma_uncached .dma_uncached.*)
        . = ALIGN(4096);
        __dma_end = .;
    }

    /* カーネルスタックの未マッピング・ガード領域 (64 KiB) */
    . = ALIGN(4096);
    __guard_page_start = .;
    . = . + 0x10000;
    __guard_page_end = .;

    /* カーネルスタック (2MB) */
    __stack_bottom = .;
    . = . + 0x200000;
    __stack_top = .;

    /* 復帰しない致命的例外専用のスタック (64 KiB) */
    . = . + 0x10000;
    __exception_stack_top = .;

    /* 自前ヒープ領域 (128MB) */
    . = ALIGN(4096);
    __heap_start = .;
    . = . + 0x08000000;
    __heap_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
    }
}
