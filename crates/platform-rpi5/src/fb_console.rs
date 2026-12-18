//! Raspberry Pi 5 (BCM2712) Mailbox Framebuffer HDMI テキストコンソール
//!
//! - SPIブートローダが初期化した HDMI フレームバッファを Mailbox Property Interface で取得し、
//!   8x8 スケーリング対応ビットマップフォント（視認性の良い16px高の2倍拡大描画）でデバッグログを表示する。
//! - HDMI モニター未接続（ヘッドレス運用）時は自動で描画をスキップし、起動を妨げない。

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};
use kernel_os::sync::SpinMutex;

const MBOX_BASE: usize = 0x10_7c01_3880;
const MBOX_READ: usize = MBOX_BASE + 0x00;
const MBOX_STATUS0: usize = MBOX_BASE + 0x18;
const MBOX_WRITE1: usize = MBOX_BASE + 0x20;
const MBOX_STATUS1: usize = MBOX_BASE + 0x38;

const MBOX_FULL: u32 = 0x8000_0000;
const MBOX_EMPTY: u32 = 0x4000_0000;
const MBOX_CH_PROP: u32 = 8;

const BG_COLOR_RGBX: u32 = 0x000F_172A; // ダークスレート背景
const FG_COLOR_RGBX: u32 = 0x00E2_E8F0; // クリーンな明灰白テキスト

#[repr(C, align(16))]
struct MboxBuffer([u32; 64]);

#[unsafe(link_section = ".dma_uncached")]
static mut MBOX_DMA_BUF: MboxBuffer = MboxBuffer([0; 64]);

struct FbConsole {
    fb_ptr: *mut u8,
    width: usize,
    height: usize,
    pitch: usize,
    is_bgr: bool,
    cols: usize,
    rows: usize,
    cur_col: usize,
    cur_row: usize,
    active: bool,
}

unsafe impl Send for FbConsole {}

// 1文字あたり 8x16 px (8x8グリフを縦2倍描画して高解像度モニターでもクッキリ読めるようにする)
const CHAR_W: usize = 8;
const CHAR_H: usize = 16;

static CONSOLE: SpinMutex<FbConsole> = SpinMutex::new(FbConsole {
    fb_ptr: core::ptr::null_mut(),
    width: 0,
    height: 0,
    pitch: 0,
    is_bgr: false,
    cols: 0,
    rows: 0,
    cur_col: 0,
    cur_row: 0,
    active: false,
});

fn valid_framebuffer(
    addr: usize,
    width: usize,
    height: usize,
    pitch: usize,
    heap_end: usize,
) -> bool {
    width >= 320
        && height >= 200
        && addr >= heap_end
        && addr % 4 == 0
        && pitch % 4 == 0
        && pitch / 4 >= width
        && pitch
            .checked_mul(height)
            .and_then(|size| addr.checked_add(size))
            .is_some_and(|end| end <= kernel_os::mmu::BLOCK_SIZE_1G)
}

#[test]
fn framebuffer_requires_aligned_32bpp_within_mapped_ram() {
    let heap = 0x1100_0000;
    let end = kernel_os::mmu::BLOCK_SIZE_1G;
    let start = end - 1280 * 200;
    assert!(valid_framebuffer(start, 320, 200, 1280, heap));
    assert!(!valid_framebuffer(start + 4, 320, 200, 1280, heap));
    assert!(!valid_framebuffer(heap - 4, 320, 200, 1280, heap));
    assert!(!valid_framebuffer(heap, 320, 200, 640, heap));
    assert!(!valid_framebuffer(heap, 320, 200, 1282, heap));
    assert!(!valid_framebuffer(heap, 320, usize::MAX, 1280, heap));
}

/// ブートローダが渡した Device Tree (`simple-framebuffer`) を優先し、
/// 見つからない場合は Mailbox Property Interface へフォールバックして HDMI コンソールを初期化する。
/// モニター未接続（ヘッドレス運用）時は `false` を返し起動を継続する。
pub fn init_hdmi_console(dtb_phys_addr: usize, heap_end: usize) -> bool {
    let valid = |&(addr, width, height, pitch, _): &(usize, usize, usize, usize, bool)| {
        valid_framebuffer(addr, width, height, pitch, heap_end)
    };
    let detected = parse_simplefb_from_dtb(dtb_phys_addr)
        .filter(valid)
        .or_else(|| query_firmware_framebuffer().filter(valid));
    let Some((fb_phys, width, height, pitch, is_bgr)) = detected else {
        return false;
    };

    let cols = (width / CHAR_W).max(1);
    let rows = (height / CHAR_H).max(1);

    let mut con = CONSOLE.lock();
    con.fb_ptr = fb_phys as *mut u8;
    con.width = width;
    con.height = height;
    con.pitch = pitch;
    con.is_bgr = is_bgr;
    con.cols = cols;
    con.rows = rows;
    con.cur_col = 0;
    con.cur_row = 0;
    con.active = true;

    con.clear_screen();
    true
}

/// Mailbox から Raspberry Pi 本体の 6バイト MAC アドレスを取得する (`0x00010003`)
pub fn query_board_mac_address() -> Option<[u8; 6]> {
    unsafe {
        let buf = &raw mut MBOX_DMA_BUF.0;
        (*buf).fill(0);
        (*buf)[0] = 8 * 4;
        (*buf)[1] = 0; // Request
        (*buf)[2] = 0x0001_0003; // Get board MAC address
        (*buf)[3] = 6;
        (*buf)[4] = 0;
        (*buf)[5] = 0;
        (*buf)[6] = 0;
        (*buf)[7] = 0; // End tag

        if !mbox_call(buf as usize) {
            return None;
        }
        let w0 = read_volatile(&(*buf)[5]);
        let w1 = read_volatile(&(*buf)[6]);
        let mac = [
            (w0 & 0xFF) as u8,
            ((w0 >> 8) & 0xFF) as u8,
            ((w0 >> 16) & 0xFF) as u8,
            ((w0 >> 24) & 0xFF) as u8,
            (w1 & 0xFF) as u8,
            ((w1 >> 8) & 0xFF) as u8,
        ];
        if mac == [0; 6] { None } else { Some(mac) }
    }
}

fn query_firmware_framebuffer() -> Option<(usize, usize, usize, usize, bool)> {
    unsafe {
        let buf = &raw mut MBOX_DMA_BUF.0;

        // Step 1: まずモニターの現在の物理サイズを問い合わせる (解像度変更は行わずそのまま採用)
        (*buf).fill(0);
        (*buf)[0] = 8 * 4;
        (*buf)[1] = 0;
        (*buf)[2] = 0x0004_0003; // Get physical (display) width/height
        (*buf)[3] = 8;
        (*buf)[4] = 0;
        (*buf)[5] = 0;
        (*buf)[6] = 0;
        (*buf)[7] = 0;

        let (req_w, req_h) = if mbox_call(buf as usize) {
            let w = read_volatile(&(*buf)[5]) as usize;
            let h = read_volatile(&(*buf)[6]) as usize;
            if w >= 320 && h >= 200 {
                (w as u32, h as u32)
            } else {
                (1280, 720)
            }
        } else {
            return None;
        };

        // Step 2: 32bpp フレームバッファの確保とピッチ取得
        (*buf).fill(0);
        (*buf)[0] = 35 * 4;
        (*buf)[1] = 0;

        (*buf)[2] = 0x0004_8003; // Set physical width/height
        (*buf)[3] = 8;
        (*buf)[4] = 8;
        (*buf)[5] = req_w;
        (*buf)[6] = req_h;

        (*buf)[7] = 0x0004_8004; // Set virtual width/height
        (*buf)[8] = 8;
        (*buf)[9] = 8;
        (*buf)[10] = req_w;
        (*buf)[11] = req_h;

        (*buf)[12] = 0x0004_8009; // Set virtual offset
        (*buf)[13] = 8;
        (*buf)[14] = 8;
        (*buf)[15] = 0;
        (*buf)[16] = 0;

        (*buf)[17] = 0x0004_8005; // Set depth = 32bpp
        (*buf)[18] = 4;
        (*buf)[19] = 4;
        (*buf)[20] = 32;

        (*buf)[21] = 0x0004_8006; // Set pixel order = RGB (1)
        (*buf)[22] = 4;
        (*buf)[23] = 4;
        (*buf)[24] = 1;

        (*buf)[25] = 0x0004_0001; // Allocate framebuffer
        (*buf)[26] = 8;
        (*buf)[27] = 8;
        (*buf)[28] = 4096;
        (*buf)[29] = 0;

        (*buf)[30] = 0x0004_0008; // Get pitch
        (*buf)[31] = 4;
        (*buf)[32] = 4;
        (*buf)[33] = 0;

        (*buf)[34] = 0; // End tag

        if !mbox_call(buf as usize) {
            return None;
        }

        let depth = read_volatile(&(*buf)[20]);
        let pixel_order = read_volatile(&(*buf)[24]);
        let fb_bus_addr = read_volatile(&(*buf)[28]);
        let fb_size = read_volatile(&(*buf)[29]);
        let pitch = read_volatile(&(*buf)[33]) as usize;
        let actual_w = read_volatile(&(*buf)[5]) as usize;
        let actual_h = read_volatile(&(*buf)[6]) as usize;

        if depth != 32 || fb_bus_addr == 0 || pitch.checked_mul(actual_h)? > fb_size as usize {
            return None;
        }

        // VideoCore バスアドレスの上位エイリアスビット (0xC000_0000) を除去して ARM 物理アドレスへ変換
        let fb_phys = (fb_bus_addr & 0x3FFF_FFFF) as usize;
        let is_bgr = pixel_order == 0;
        Some((fb_phys, actual_w, actual_h, pitch, is_bgr))
    }
}

/// Flattened Device Tree (FDT) から `simple-framebuffer` (32bpp `a8r8g8b8` / `x8r8g8b8`) を探索する
fn parse_simplefb_from_dtb(dtb_pa: usize) -> Option<(usize, usize, usize, usize, bool)> {
    if dtb_pa < 4096 || dtb_pa > 0x4000_0000 - 40 || (dtb_pa & 0x3) != 0 {
        return None;
    }
    unsafe {
        let hdr = core::slice::from_raw_parts(dtb_pa as *const u8, 40);
        let magic = u32::from_be_bytes(hdr[0..4].try_into().ok()?);
        if magic != 0xD00D_FEED {
            return None;
        }
        let total_size = u32::from_be_bytes(hdr[4..8].try_into().ok()?) as usize;
        if !(64..=2 * 1024 * 1024).contains(&total_size) || total_size > 0x4000_0000 - dtb_pa {
            return None;
        }
        let off_struct = u32::from_be_bytes(hdr[8..12].try_into().ok()?) as usize;
        let off_strings = u32::from_be_bytes(hdr[12..16].try_into().ok()?) as usize;
        if off_struct >= total_size || off_strings >= total_size {
            return None;
        }

        let blob = core::slice::from_raw_parts(dtb_pa as *const u8, total_size);
        let mut pos = off_struct;

        let mut in_fb_node = false;
        let mut fb_depth_level = 0usize;
        let mut cur_depth = 0usize;
        let mut reg: Option<(usize, usize)> = None;
        let mut width: Option<usize> = None;
        let mut height: Option<usize> = None;
        let mut stride: Option<usize> = None;
        let mut is_32bpp = false;
        let mut is_bgr = true;

        while pos + 4 <= total_size {
            let token = u32::from_be_bytes(blob[pos..pos + 4].try_into().ok()?);
            pos += 4;
            match token {
                1 => {
                    // FDT_BEGIN_NODE
                    cur_depth += 1;
                    let name_end = blob[pos..].iter().position(|&b| b == 0)?;
                    let name = core::str::from_utf8(&blob[pos..pos + name_end]).unwrap_or("");
                    pos = (pos + name_end + 1 + 3) & !3;
                    if name.starts_with("framebuffer") {
                        in_fb_node = true;
                        fb_depth_level = cur_depth;
                        reg = None;
                        width = None;
                        height = None;
                        stride = None;
                        is_32bpp = false;
                    }
                }
                2 => {
                    // FDT_END_NODE
                    if in_fb_node && cur_depth == fb_depth_level {
                        if is_32bpp
                            && let (Some((a, size)), Some(w), Some(h), Some(s)) =
                                (reg, width, height, stride)
                            && s.checked_mul(h)? <= size
                        {
                            // DTB reg は物理アドレス。Mailbox 用のエイリアスマスクは適用しない。
                            return Some((a, w, h, s, is_bgr));
                        }
                        in_fb_node = false;
                    }
                    cur_depth = cur_depth.saturating_sub(1);
                }
                3 => {
                    // FDT_PROP
                    if pos + 8 > total_size {
                        return None;
                    }
                    let len = u32::from_be_bytes(blob[pos..pos + 4].try_into().ok()?) as usize;
                    let nameoff =
                        u32::from_be_bytes(blob[pos + 4..pos + 8].try_into().ok()?) as usize;
                    pos += 8;
                    if pos + len > total_size || off_strings + nameoff >= total_size {
                        return None;
                    }
                    let val = &blob[pos..pos + len];
                    pos = (pos + len + 3) & !3;

                    let s_slice = &blob[off_strings + nameoff..];
                    let s_end = s_slice.iter().position(|&b| b == 0)?;
                    let prop_name = core::str::from_utf8(&s_slice[..s_end]).unwrap_or("");

                    if prop_name == "compatible"
                        && val
                            .windows(18)
                            .any(|w| w == b"simple-framebuffer")
                    {
                        in_fb_node = true;
                        fb_depth_level = cur_depth;
                    }

                    if in_fb_node && cur_depth == fb_depth_level {
                        match prop_name {
                            "reg" if len == 16 => {
                                reg = Some((
                                    u64::from_be_bytes(val[..8].try_into().ok()?) as usize,
                                    u64::from_be_bytes(val[8..].try_into().ok()?) as usize,
                                ));
                            }
                            "reg" if len == 8 => {
                                reg = Some((
                                    u32::from_be_bytes(val[..4].try_into().ok()?) as usize,
                                    u32::from_be_bytes(val[4..].try_into().ok()?) as usize,
                                ));
                            }
                            "width" if len == 4 => {
                                width =
                                    Some(u32::from_be_bytes(val.try_into().ok()?) as usize);
                            }
                            "height" if len == 4 => {
                                height =
                                    Some(u32::from_be_bytes(val.try_into().ok()?) as usize);
                            }
                            "stride" if len == 4 => {
                                stride =
                                    Some(u32::from_be_bytes(val.try_into().ok()?) as usize);
                            }
                            "format" => {
                                let fmt_s = core::str::from_utf8(val).unwrap_or("");
                                if fmt_s.starts_with("a8r8g8b8") || fmt_s.starts_with("x8r8g8b8") {
                                    is_32bpp = true;
                                    is_bgr = true;
                                } else if fmt_s.starts_with("a8b8g8r8")
                                    || fmt_s.starts_with("x8b8g8r8")
                                {
                                    is_32bpp = true;
                                    is_bgr = false;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                4 => {} // FDT_NOP
                9 => break, // FDT_END
                _ => return None,
            }
        }
    }
    None
}

fn mbox_call(buf_phys_addr: usize) -> bool {
    if (buf_phys_addr & 0xF) != 0 || buf_phys_addr >= 0x4000_0000 {
        return false;
    }
    let msg = ((buf_phys_addr as u32) & !0xF) | MBOX_CH_PROP;
    fence(Ordering::SeqCst);

    unsafe {
        let mut timeout = 5_000_000u32;
        while (read_volatile(MBOX_STATUS1 as *const u32) & MBOX_FULL) != 0 {
            timeout -= 1;
            if timeout == 0 {
                return false;
            }
            core::hint::spin_loop();
        }
        write_volatile(MBOX_WRITE1 as *mut u32, msg);

        timeout = 5_000_000;
        loop {
            while (read_volatile(MBOX_STATUS0 as *const u32) & MBOX_EMPTY) != 0 {
                timeout -= 1;
                if timeout == 0 {
                    return false;
                }
                core::hint::spin_loop();
            }
            let resp = read_volatile(MBOX_READ as *const u32);
            if (resp & 0xF) == MBOX_CH_PROP {
                fence(Ordering::SeqCst);
                let code = read_volatile((buf_phys_addr + 4) as *const u32);
                return code == 0x8000_0000;
            }
        }
    }
}

pub fn console_puts(s: &str) {
    let mut con = CONSOLE.lock();
    if !con.active {
        return;
    }
    for b in s.bytes() {
        con.put_byte(b);
    }
}

/// パニック・CPU例外ハンドラ専用の非ブロッキング出力 (`CONSOLE` ロック保持中の再入デッドロックを防止)
pub fn console_try_puts(s: &str) {
    let Some(mut con) = CONSOLE.try_lock() else {
        return;
    };
    if !con.active {
        return;
    }
    for b in s.bytes() {
        con.put_byte(b);
    }
}

impl FbConsole {
    fn pack_color(&self, rgb: u32) -> u32 {
        if self.is_bgr {
            rgb
        } else {
            let r = (rgb >> 16) & 0xFF;
            let g = (rgb >> 8) & 0xFF;
            let b = rgb & 0xFF;
            (b << 16) | (g << 8) | r
        }
    }

    fn clear_screen(&mut self) {
        let bg = self.pack_color(BG_COLOR_RGBX);
        for y in 0..self.height {
            let row_ptr = unsafe { self.fb_ptr.add(y * self.pitch) as *mut u32 };
            for x in 0..self.width {
                unsafe {
                    write_volatile(row_ptr.add(x), bg);
                }
            }
        }
    }

    fn scroll_up_one_line(&mut self) {
        let line_bytes = CHAR_H * self.pitch;
        let active_h = self.rows * CHAR_H;
        if active_h > CHAR_H {
            unsafe {
                core::ptr::copy(
                    self.fb_ptr.add(line_bytes),
                    self.fb_ptr,
                    (active_h - CHAR_H) * self.pitch,
                );
            }
        }
        let bg = self.pack_color(BG_COLOR_RGBX);
        for y in (active_h - CHAR_H)..self.height {
            let row_ptr = unsafe { self.fb_ptr.add(y * self.pitch) as *mut u32 };
            for x in 0..self.width {
                unsafe {
                    write_volatile(row_ptr.add(x), bg);
                }
            }
        }
    }

    fn put_byte(&mut self, ch: u8) {
        match ch {
            b'\r' => {
                self.cur_col = 0;
            }
            b'\n' => {
                self.cur_col = 0;
                self.cur_row += 1;
                if self.cur_row >= self.rows {
                    self.scroll_up_one_line();
                    self.cur_row = self.rows - 1;
                }
            }
            _ => {
                let glyph = glyph_8x8(ch);
                let px_x = self.cur_col * CHAR_W;
                let px_y = self.cur_row * CHAR_H;
                let fg = self.pack_color(FG_COLOR_RGBX);
                let bg = self.pack_color(BG_COLOR_RGBX);

                for (gy, &bits) in glyph.iter().enumerate() {
                    for dup in 0..2 {
                        let y = px_y + gy * 2 + dup;
                        let row_ptr = unsafe { self.fb_ptr.add(y * self.pitch) as *mut u32 };
                        for gx in 0..8 {
                            let on = ((bits >> (7 - gx)) & 1) != 0;
                            unsafe {
                                write_volatile(row_ptr.add(px_x + gx), if on { fg } else { bg });
                            }
                        }
                    }
                }

                self.cur_col += 1;
                if self.cur_col >= self.cols {
                    self.cur_col = 0;
                    self.cur_row += 1;
                    if self.cur_row >= self.rows {
                        self.scroll_up_one_line();
                        self.cur_row = self.rows - 1;
                    }
                }
            }
        }
    }
}

/// 標準 ASCII (0x20..=0x7E) 8x8 ビットマップフォント (MSB = 左端ピクセル)
const fn glyph_8x8(ch: u8) -> &'static [u8; 8] {
    const FONT: [[u8; 8]; 95] = [
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // ' '
        [0x18, 0x3C, 0x3C, 0x18, 0x18, 0x00, 0x18, 0x00], // '!'
        [0x6C, 0x6C, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00], // '"'
        [0x6C, 0x6C, 0xFE, 0x6C, 0xFE, 0x6C, 0x6C, 0x00], // '#'
        [0x18, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x18, 0x00], // '$'
        [0x00, 0xC6, 0xCC, 0x18, 0x30, 0x66, 0xC6, 0x00], // '%'
        [0x38, 0x6C, 0x38, 0x76, 0xDC, 0xCC, 0x76, 0x00], // '&'
        [0x18, 0x18, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00], // '''
        [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00], // '('
        [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00], // ')'
        [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00], // '*'
        [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00], // '+'
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30], // ','
        [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00], // '-'
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00], // '.'
        [0x06, 0x0C, 0x18, 0x30, 0x60, 0xC0, 0x80, 0x00], // '/'
        [0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x3C, 0x00], // '0'
        [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00], // '1'
        [0x3C, 0x66, 0x06, 0x1C, 0x30, 0x66, 0x7E, 0x00], // '2'
        [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00], // '3'
        [0x0C, 0x1C, 0x3C, 0x6C, 0x7E, 0x0C, 0x1E, 0x00], // '4'
        [0x7E, 0x60, 0x7C, 0x06, 0x06, 0x66, 0x3C, 0x00], // '5'
        [0x1C, 0x30, 0x60, 0x7C, 0x66, 0x66, 0x3C, 0x00], // '6'
        [0x7E, 0x66, 0x06, 0x0C, 0x18, 0x18, 0x18, 0x00], // '7'
        [0x3C, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x3C, 0x00], // '8'
        [0x3C, 0x66, 0x66, 0x3E, 0x06, 0x0C, 0x38, 0x00], // '9'
        [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x00], // ':'
        [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x30], // ';'
        [0x0C, 0x18, 0x30, 0x60, 0x30, 0x18, 0x0C, 0x00], // '<'
        [0x00, 0x00, 0x7E, 0x00, 0x00, 0x7E, 0x00, 0x00], // '='
        [0x30, 0x18, 0x0C, 0x06, 0x0C, 0x18, 0x30, 0x00], // '>'
        [0x3C, 0x66, 0x06, 0x0C, 0x18, 0x00, 0x18, 0x00], // '?'
        [0x3E, 0x63, 0x7B, 0x7B, 0x7B, 0x60, 0x3E, 0x00], // '@'
        [0x18, 0x3C, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x00], // 'A'
        [0xFC, 0x66, 0x66, 0x7C, 0x66, 0x66, 0xFC, 0x00], // 'B'
        [0x3C, 0x66, 0xC0, 0xC0, 0xC0, 0x66, 0x3C, 0x00], // 'C'
        [0xF8, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0xF8, 0x00], // 'D'
        [0xFE, 0x62, 0x68, 0x78, 0x68, 0x62, 0xFE, 0x00], // 'E'
        [0xFE, 0x62, 0x68, 0x78, 0x68, 0x60, 0xF0, 0x00], // 'F'
        [0x3C, 0x66, 0xC0, 0xC0, 0xCE, 0x66, 0x3E, 0x00], // 'G'
        [0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00], // 'H'
        [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'I'
        [0x1E, 0x0C, 0x0C, 0x0C, 0xCC, 0xCC, 0x78, 0x00], // 'J'
        [0xE6, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0xE6, 0x00], // 'K'
        [0xF0, 0x60, 0x60, 0x60, 0x62, 0x66, 0xFE, 0x00], // 'L'
        [0xC6, 0xEE, 0xFE, 0xFE, 0xD6, 0xC6, 0xC6, 0x00], // 'M'
        [0xC6, 0xE6, 0xF6, 0xDE, 0xCE, 0xC6, 0xC6, 0x00], // 'N'
        [0x38, 0x6C, 0xC6, 0xC6, 0xC6, 0x6C, 0x38, 0x00], // 'O'
        [0xFC, 0x66, 0x66, 0x7C, 0x60, 0x60, 0xF0, 0x00], // 'P'
        [0x38, 0x6C, 0xC6, 0xC6, 0xDA, 0xCC, 0x76, 0x00], // 'Q'
        [0xFC, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0xE6, 0x00], // 'R'
        [0x3C, 0x66, 0x60, 0x3C, 0x06, 0x66, 0x3C, 0x00], // 'S'
        [0x7E, 0x5A, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'T'
        [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00], // 'U'
        [0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00], // 'V'
        [0xC6, 0xC6, 0xC6, 0xD6, 0xFE, 0xEE, 0xC6, 0x00], // 'W'
        [0xC6, 0x6C, 0x38, 0x38, 0x6C, 0xC6, 0xC6, 0x00], // 'X'
        [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x3C, 0x00], // 'Y'
        [0xFE, 0xC6, 0x8C, 0x18, 0x32, 0x66, 0xFE, 0x00], // 'Z'
        [0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00], // '['
        [0xC0, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x02, 0x00], // '\'
        [0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00], // ']'
        [0x10, 0x38, 0x6C, 0xC6, 0x00, 0x00, 0x00, 0x00], // '^'
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF], // '_'
        [0x30, 0x18, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00], // '`'
        [0x00, 0x00, 0x3C, 0x06, 0x3E, 0x66, 0x3B, 0x00], // 'a'
        [0xE0, 0x60, 0x7C, 0x66, 0x66, 0x66, 0xDC, 0x00], // 'b'
        [0x00, 0x00, 0x3C, 0x66, 0x60, 0x66, 0x3C, 0x00], // 'c'
        [0x1E, 0x06, 0x3E, 0x66, 0x66, 0x66, 0x3B, 0x00], // 'd'
        [0x00, 0x00, 0x3C, 0x66, 0x7E, 0x60, 0x3C, 0x00], // 'e'
        [0x1C, 0x36, 0x30, 0x78, 0x30, 0x30, 0x78, 0x00], // 'f'
        [0x00, 0x00, 0x3B, 0x66, 0x66, 0x3E, 0x06, 0x7C], // 'g'
        [0xE0, 0x60, 0x6C, 0x76, 0x66, 0x66, 0xE6, 0x00], // 'h'
        [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'i'
        [0x06, 0x00, 0x06, 0x06, 0x06, 0x66, 0x66, 0x3C], // 'j'
        [0xE0, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0xE6, 0x00], // 'k'
        [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'l'
        [0x00, 0x00, 0xEC, 0xFE, 0xD6, 0xC6, 0xC6, 0x00], // 'm'
        [0x00, 0x00, 0xDC, 0x66, 0x66, 0x66, 0x66, 0x00], // 'n'
        [0x00, 0x00, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0x00], // 'o'
        [0x00, 0x00, 0xDC, 0x66, 0x66, 0x7C, 0x60, 0xF0], // 'p'
        [0x00, 0x00, 0x3B, 0x66, 0x66, 0x3E, 0x06, 0x0F], // 'q'
        [0x00, 0x00, 0xDC, 0x76, 0x60, 0x60, 0xF0, 0x00], // 'r'
        [0x00, 0x00, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x00], // 's'
        [0x10, 0x30, 0x7C, 0x30, 0x30, 0x34, 0x18, 0x00], // 't'
        [0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x3B, 0x00], // 'u'
        [0x00, 0x00, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00], // 'v'
        [0x00, 0x00, 0xC6, 0xC6, 0xD6, 0xFE, 0x6C, 0x00], // 'w'
        [0x00, 0x00, 0xC6, 0x6C, 0x38, 0x6C, 0xC6, 0x00], // 'x'
        [0x00, 0x00, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x7C], // 'y'
        [0x00, 0x00, 0x7E, 0x4C, 0x18, 0x32, 0x7E, 0x00], // 'z'
        [0x0E, 0x18, 0x18, 0x70, 0x18, 0x18, 0x0E, 0x00], // '{'
        [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00], // '|'
        [0x70, 0x18, 0x18, 0x0E, 0x18, 0x18, 0x70, 0x00], // '}'
        [0x76, 0xDC, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // '~'
    ];

    if ch >= 0x20 && ch <= 0x7E {
        &FONT[(ch - 0x20) as usize]
    } else {
        &FONT[(b'?' - 0x20) as usize]
    }
}
