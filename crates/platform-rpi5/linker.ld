ENTRY(_start)

SECTIONS
{
    /* Raspberry Pi 5 (kernel_2712.img) 標準ロードアドレス */
    . = 0x00080000;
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

    /* RP1 PCIe DMA / Mailbox / SDHCI 用の非キャッシュ領域 (2MB) */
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
    . = . + 0x00200000;
    __stack_top = .;

    /* 復帰しない致命的例外専用のスタック (64 KiB) */
    . = . + 0x10000;
    __exception_stack_top = .;

    /* 自前ヒープ領域 (256MB: 4GB搭載Pi 5の低位1GB内に余裕をもって収まるサイズ) */
    . = ALIGN(4096);
    __heap_start = .;
    . = . + 0x10000000;
    __heap_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
    }
}
