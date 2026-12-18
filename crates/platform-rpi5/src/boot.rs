//! Raspberry Pi 5 (BCM2712 Cortex-A76) ベアメタルブートアセンブリ & ステータスLED制御

use crate::fb_console;
use core::ptr::{read_volatile, write_volatile};

/// BCM2712 AON GPIO (オンボード ACT LED = AON GPIO 9, Active-Low/High トグル用)
const BCM2712_GIO_AON_BASE: usize = 0x10_7d51_7c00;
const GIO_AON_DATA: usize = BCM2712_GIO_AON_BASE + 0x04;
const GIO_AON_IODIR: usize = BCM2712_GIO_AON_BASE + 0x08;
const ACT_LED_BIT: u32 = 1 << 9;

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    .section .text.boot
    .global _start
_start:
    // x0 には SPI ブートローダから渡された DTB の物理アドレスが入っているため x19 に退避
    mov     x19, x0

    // コア0以外を停止 (Cortex-A76 DynamIQ では MPIDR_EL1 Aff1 [15:8] にコア番号が入る場合があるため Aff0|Aff1 両方確認)
    mrs     x1, mpidr_el1
    ubfx    x2, x1, #0, #16
    cbnz    x2, .Lrpi_park

    // CurrentEL を確認し、EL2 なら EL1h へ遷移
    mrs     x1, CurrentEL
    lsr     x1, x1, #2
    cmp     x1, #2
    b.ne    .Lrpi_el1

    // EL1 からのタイマーアクセス許可
    mov     x1, #3
    msr     cnthctl_el2, x1
    msr     cntvoff_el2, xzr

    // EL2 FP/SIMD/Crypto トラップ解除
    msr     cptr_el2, xzr

    // EL1 AArch64 実行モード (HCR_EL2.RW = 1)
    mov     x1, #(1 << 31)
    msr     hcr_el2, x1

    // D|A|I|F マスク + EL1h (0x3c5)
    mov     x1, #0x3c5
    msr     spsr_el2, x1

    adr     x1, .Lrpi_el1
    msr     elr_el2, x1
    eret

.Lrpi_el1:
    // ARMv8 NEON + Cryptography Extensions (AES/PMULL/SHA2) を有効化
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
    isb

    // 例外ベクタテーブルを設定
    ldr     x1, =rpi5_exception_vectors
    msr     vbar_el1, x1
    isb

    // スタックポインタ設定
    ldr     x1, =__stack_top
    mov     sp, x1

    // .bss クリア
    ldr     x1, =__bss_start
    ldr     x2, =__bss_end
.Lrpi_bss_loop:
    cmp     x1, x2
    b.hs    .Lrpi_bss_done
    str     xzr, [x1], #8
    b       .Lrpi_bss_loop
.Lrpi_bss_done:

    // .dma_uncached クリア
    ldr     x1, =__dma_start
    ldr     x2, =__dma_end
.Lrpi_dma_loop:
    cmp     x1, x2
    b.hs    .Lrpi_dma_done
    str     xzr, [x1], #8
    b       .Lrpi_dma_loop
.Lrpi_dma_done:

    // 第1引数 x0 に DTB アドレスを戻して Rust エントリへ
    mov     x0, x19
    bl      rpi5_rust_entry

.Lrpi_park:
    wfe
    b       .Lrpi_park

    .balign 2048
    .global rpi5_exception_vectors
rpi5_exception_vectors:
    b       .Lrpi_exc_sync
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_sync
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_sync
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_sync
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_other
    .balign 128
    b       .Lrpi_exc_other

.Lrpi_exc_sync:
    mov     x0, #0
    b       .Lrpi_exc_common
.Lrpi_exc_other:
    mov     x0, #1
.Lrpi_exc_common:
    // 通常の SP がガード領域を指していても Rust ハンドラを呼べるようにする。
    ldr     x4, =__exception_stack_top
    mov     sp, x4
    mrs     x1, esr_el1
    mrs     x2, elr_el1
    mrs     x3, far_el1
    bl      rpi5_fatal_exception
    b       .Lrpi_park
"#
);

/// オンボード ACT LED を出力設定にして指定状態にセットする
pub fn set_act_led(on: bool) {
    unsafe {
        let dir = read_volatile(GIO_AON_IODIR as *const u32);
        write_volatile(GIO_AON_IODIR as *mut u32, dir & !ACT_LED_BIT);
        let data = read_volatile(GIO_AON_DATA as *const u32);
        if on {
            write_volatile(GIO_AON_DATA as *mut u32, data | ACT_LED_BIT);
        } else {
            write_volatile(GIO_AON_DATA as *mut u32, data & !ACT_LED_BIT);
        }
    }
}

pub fn blink_status_code(pulses: usize) {
    for _ in 0..pulses {
        set_act_led(true);
        delay_cycles(8_000_000);
        set_act_led(false);
        delay_cycles(8_000_000);
    }
}

#[inline]
pub fn delay_cycles(mut count: u64) {
    while count > 0 {
        core::hint::spin_loop();
        count -= 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
extern "C" fn rpi5_fatal_exception(_kind: u64, esr: u64, elr: u64, far: u64) -> ! {
    let mut buf = [0u8; 128];
    fb_console::console_try_puts("\n[FATAL CPU EXCEPTION] ESR=");
    fb_console::console_try_puts(fmt_hex(esr, &mut buf[0..18]));
    fb_console::console_try_puts(" ELR=");
    fb_console::console_try_puts(fmt_hex(elr, &mut buf[18..36]));
    fb_console::console_try_puts(" FAR=");
    fb_console::console_try_puts(fmt_hex(far, &mut buf[36..54]));
    fb_console::console_try_puts(" -> triggering watchdog reboot...\n");

    for _ in 0..3 {
        blink_status_code(3);
        delay_cycles(15_000_000);
    }
    crate::watchdog::reboot_now();
}

fn fmt_hex(mut v: u64, out: &mut [u8]) -> &str {
    out[0] = b'0';
    out[1] = b'x';
    for i in (0..16).rev() {
        let n = (v & 0xF) as u8;
        out[2 + i] = if n < 10 { b'0' + n } else { b'a' + (n - 10) };
        v >>= 4;
    }
    core::str::from_utf8(&out[..18]).unwrap_or("0x?")
}
