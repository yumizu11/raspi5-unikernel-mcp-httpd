//! AArch64 ベアメタル起動アセンブリ（EL2→EL1遷移・SIMD/AES有効化・例外ベクタ・PSCIシャットダウン）

use crate::uart;

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    .section .text.boot
    .global _start
_start:
    // CPU 0 以外のセカンダリコアは省電力待機させる
    mrs     x1, mpidr_el1
    and     x1, x1, #0xff
    cbnz    x1, .Lpark_core

    // 現在の Exception Level を確認 (CurrentEL bits [3:2])
    mrs     x1, CurrentEL
    lsr     x1, x1, #2
    cmp     x1, #2
    b.ne    .Lel1_entry

    // EL2 から EL1h への安全な遷移設定
    // 1. EL1 での物理タイマーアクセスを許可
    mov     x1, #3
    msr     cnthctl_el2, x1
    msr     cntvoff_el2, xzr

    // 2. EL2 での FP/SIMD/Crypto トラップを無効化
    msr     cptr_el2, xzr

    // 3. EL1 を AArch64 実行状態に設定 (HCR_EL2.RW = 1)
    mov     x1, #(1 << 31)
    msr     hcr_el2, x1

    // 4. SPSR_EL2 = D|A|I|F masked + EL1h (0x3c5)
    mov     x1, #0x3c5
    msr     spsr_el2, x1

    adr     x1, .Lel1_entry
    msr     elr_el2, x1
    eret

.Lel1_entry:
    // Rustコードに入る前に必ず FP/SIMD/AES/SHA2 アクセスを有効化 (CPACR_EL1.FPEN = 0b11)
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
    isb

    // 例外ベクタテーブルを設定
    ldr     x1, =exception_vector_table
    msr     vbar_el1, x1
    isb

    // カーネルスタックを設定
    ldr     x1, =__stack_top
    mov     sp, x1

    // .bss セクションをゼロ初期化
    ldr     x1, =__bss_start
    ldr     x2, =__bss_end
.Lbss_loop:
    cmp     x1, x2
    b.hs    .Lbss_done
    str     xzr, [x1], #8
    b       .Lbss_loop
.Lbss_done:

    // .dma_uncached セクションもゼロ初期化
    ldr     x1, =__dma_start
    ldr     x2, =__dma_end
.Ldma_loop:
    cmp     x1, x2
    b.hs    .Ldma_done
    str     xzr, [x1], #8
    b       .Ldma_loop
.Ldma_done:

    bl      rust_boot_entry

.Lpark_core:
    wfe
    b       .Lpark_core

    // AArch64 例外ベクタテーブル (2048バイト境界、各エントリ128バイト)
    .balign 2048
    .global exception_vector_table
exception_vector_table:
    // Current EL with SP0
    b       .Lexc_sync
    .balign 128
    b       .Lexc_irq
    .balign 128
    b       .Lexc_fiq
    .balign 128
    b       .Lexc_serror
    // Current EL with SPx
    .balign 128
    b       .Lexc_sync
    .balign 128
    b       .Lexc_irq
    .balign 128
    b       .Lexc_fiq
    .balign 128
    b       .Lexc_serror
    // Lower EL AArch64
    .balign 128
    b       .Lexc_sync
    .balign 128
    b       .Lexc_irq
    .balign 128
    b       .Lexc_fiq
    .balign 128
    b       .Lexc_serror
    // Lower EL AArch32
    .balign 128
    b       .Lexc_sync
    .balign 128
    b       .Lexc_irq
    .balign 128
    b       .Lexc_fiq
    .balign 128
    b       .Lexc_serror

.Lexc_sync:
    mov     x0, #0
    b       .Lexc_common
.Lexc_irq:
    mov     x0, #1
    b       .Lexc_common
.Lexc_fiq:
    mov     x0, #2
    b       .Lexc_common
.Lexc_serror:
    mov     x0, #3
.Lexc_common:
    // 通常の SP がガード領域を指していても Rust ハンドラを呼べるようにする。
    ldr     x4, =__exception_stack_top
    mov     sp, x4
    mrs     x1, esr_el1
    mrs     x2, elr_el1
    mrs     x3, far_el1
    bl      handle_fatal_exception
    b       .Lpark_core
"#
);

#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
extern "C" fn handle_fatal_exception(kind: u64, esr: u64, elr: u64, far: u64) -> ! {
    uart::puts("\n[FATAL EXCEPTION] kind=");
    uart::put_hex_u64(kind);
    uart::puts(" ESR_EL1=");
    uart::put_hex_u64(esr);
    uart::puts(" ELR_EL1=");
    uart::put_hex_u64(elr);
    uart::puts(" FAR_EL1=");
    uart::put_hex_u64(far);
    uart::puts(" -> PSCI SYSTEM_RESET\n");
    psci_system_reset();
}

/// PSCI `SYSTEM_RESET` (0x8400_0009) により致命的障害発生時に自動再起動する (H3対策)
#[cfg(target_arch = "aarch64")]
pub fn psci_system_reset() -> ! {
    unsafe {
        core::arch::asm!(
            "ldr x0, =0x84000009",
            "hvc #0",
            options(nomem, nostack)
        );
    }
    loop {
        core::hint::spin_loop();
    }
}

/// PSCI `SYSTEM_OFF` (0x8400_0008) によりQEMU仮想マシンをクリーンシャットダウンする
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
pub fn psci_system_off() -> ! {
    unsafe {
        core::arch::asm!(
            "ldr x0, =0x84000008",
            "hvc #0",
            options(nomem, nostack)
        );
    }
    loop {
        core::hint::spin_loop();
    }
}
