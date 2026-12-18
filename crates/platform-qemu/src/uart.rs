//! QEMU `virt` マシン用 PL011 UART (`0x0900_0000`) ミニマルドライバ

use core::ptr::{read_volatile, write_volatile};

const PL011_BASE: usize = 0x0900_0000;
const UARTDR: usize = PL011_BASE + 0x00;
const UARTFR: usize = PL011_BASE + 0x18;
const UARTFR_TXFF: u32 = 1 << 5;

#[inline]
pub fn putc(byte: u8) {
    unsafe {
        while (read_volatile(UARTFR as *const u32) & UARTFR_TXFF) != 0 {
            core::hint::spin_loop();
        }
        write_volatile(UARTDR as *mut u32, byte as u32);
    }
}

pub fn puts(s: &str) {
    for b in s.bytes() {
        if b == b'\n' {
            putc(b'\r');
        }
        putc(b);
    }
}

pub fn put_hex_u64(mut val: u64) {
    puts("0x");
    let mut buf = [0u8; 16];
    for i in (0..16).rev() {
        let nibble = (val & 0xF) as u8;
        buf[i] = if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        };
        val >>= 4;
    }
    for &c in &buf {
        putc(c);
    }
}
