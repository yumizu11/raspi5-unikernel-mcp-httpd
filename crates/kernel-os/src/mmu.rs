//! AArch64 VMSAv8-64 4KB粒度 4階層（40-bit 1TB アイデンティティ空間）ページテーブル管理
//!
//! コード領域（RX）、定数領域（RO + XN）、データ/ヒープ/スタック領域（RW + XN）、
//! DMA非キャッシュ領域（RW + XN + Non-Cacheable）、MMIO領域（Device-nGnRnE + XN）を
//! 4KB または 2MB 単位で厳密に分離し、ハードウェアレベルで W^X 保護を強制する。

pub const PAGE_SIZE_4K: usize = 4096;
pub const BLOCK_SIZE_2M: usize = 2 * 1024 * 1024;
pub const BLOCK_SIZE_1G: usize = 1024 * 1024 * 1024;

/// MAIR_EL1 の属性インデックス
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum MemoryAttr {
    /// AttrIdx 0: Device-nGnRnE (MMIOレジスタ用)
    DeviceNGnRnE = 0,
    /// AttrIdx 1: Normal Write-Back Read/Write-Allocate Inner Shareable (通常RAM用)
    NormalCacheable = 1,
    /// AttrIdx 2: Normal Non-Cacheable Inner Shareable (DMAリングバッファ用)
    NormalNonCacheable = 2,
}

/// MAIR_EL1 に設定する値:
/// - Attr0 = 0x00 (Device-nGnRnE)
/// - Attr1 = 0xFF (Normal Inner/Outer Write-Back Non-transient RW-Allocate)
/// - Attr2 = 0x44 (Normal Inner/Outer Non-Cacheable)
pub const MAIR_EL1_VALUE: u64 = 0x0000_0000_0044_FF00;

/// ページのアクセス・実行権限（W^X 制約を型で表現）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagePerm {
    /// カーネル実行コード: 読み取り専用・EL1実行可 (RX)
    KernelExecOnly,
    /// 読み取り専用データ: 読み取り専用・実行不可 (RO + UXN + PXN)
    ReadOnlyNoExec,
    /// データ・ヒープ・スタック・DMA・MMIO: 読み書き可・実行不可 (RW + UXN + PXN)
    ReadWriteNoExec,
}

impl PagePerm {
    const fn descriptor_bits(self) -> u64 {
        const UXN: u64 = 1 << 54;
        const PXN: u64 = 1 << 53;
        const AP_RO_EL1: u64 = 0b10 << 6;
        const AP_RW_EL1: u64 = 0b00 << 6;

        match self {
            // W^X: 実行可能なページは必ず書き込み禁止 (AP_RO_EL1)
            Self::KernelExecOnly => AP_RO_EL1 | UXN,
            Self::ReadOnlyNoExec => AP_RO_EL1 | UXN | PXN,
            Self::ReadWriteNoExec => AP_RW_EL1 | UXN | PXN,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MemoryRegion {
    pub phys_start: usize,
    pub size: usize,
    pub attr: MemoryAttr,
    pub perm: PagePerm,
}

#[repr(C, align(4096))]
#[derive(Clone)]
pub struct PageTable {
    pub entries: [u64; 512],
}

impl PageTable {
    pub const fn zeroed() -> Self {
        Self { entries: [0; 512] }
    }
}

const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE_OR_L3_PAGE: u64 = 1 << 1;
const DESC_AF: u64 = 1 << 10;
const SH_INNER_SHAREABLE: u64 = 0b11 << 8;
const SH_OUTER_SHAREABLE: u64 = 0b10 << 8;
const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// 静的プールからサブテーブルを切り出して4階層アイデンティティページテーブルを構築するビルダ
pub struct StaticPageTableBuilder<'a> {
    pub root_l0: &'a mut PageTable,
    pool: &'a mut [PageTable],
    pool_used: usize,
}

impl<'a> StaticPageTableBuilder<'a> {
    pub fn new(root_l0: &'a mut PageTable, pool: &'a mut [PageTable]) -> Self {
        root_l0.entries.fill(0);
        for t in pool.iter_mut() {
            t.entries.fill(0);
        }
        Self {
            root_l0,
            pool,
            pool_used: 0,
        }
    }

    pub fn tables_used(&self) -> usize {
        self.pool_used
    }

    fn alloc_table(&mut self) -> *mut PageTable {
        assert!(
            self.pool_used < self.pool.len(),
            "Static page table pool exhausted"
        );
        let ptr = &mut self.pool[self.pool_used] as *mut PageTable;
        self.pool_used += 1;
        ptr
    }

    fn make_leaf_attrs(attr: MemoryAttr, perm: PagePerm) -> u64 {
        let attr_idx = (attr as u64) << 2;
        let sh = match attr {
            MemoryAttr::DeviceNGnRnE => SH_OUTER_SHAREABLE,
            MemoryAttr::NormalCacheable | MemoryAttr::NormalNonCacheable => SH_INNER_SHAREABLE,
        };
        DESC_AF | sh | attr_idx | perm.descriptor_bits()
    }

    /// 指定されたアイデンティティマッピング領域（VA == PA）を登録する
    /// 境界とサイズに応じて 1GBブロック / 2MBブロック / 4KBページ を自動選択し、
    /// 既存の大きなブロックを細分化する必要がある場合も自動でサブテーブルへ展開する。
    /// 細分化済みの領域を大きなブロックで上書きしようとした場合は停止する。
    pub fn map_identity_region(&mut self, region: MemoryRegion) {
        if region.size == 0 {
            return;
        }
        assert_eq!(
            region.phys_start % PAGE_SIZE_4K,
            0,
            "Region start must be 4KB aligned"
        );
        assert_eq!(
            region.size % PAGE_SIZE_4K,
            0,
            "Region size must be 4KB multiple"
        );

        let mut addr = region.phys_start;
        let end = region
            .phys_start
            .checked_add(region.size)
            .expect("Region address overflow");
        let leaf_attrs = Self::make_leaf_attrs(region.attr, region.perm);

        while addr < end {
            let rem = end - addr;
            if addr % BLOCK_SIZE_1G == 0 && rem >= BLOCK_SIZE_1G {
                self.map_1g_block(addr, leaf_attrs);
                addr += BLOCK_SIZE_1G;
            } else if addr % BLOCK_SIZE_2M == 0 && rem >= BLOCK_SIZE_2M {
                self.map_2m_block(addr, leaf_attrs);
                addr += BLOCK_SIZE_2M;
            } else {
                self.map_4k_page(addr, leaf_attrs);
                addr += PAGE_SIZE_4K;
            }
        }
    }

    fn ensure_next_table(&mut self, parent: *mut PageTable, idx: usize, level_block_size: usize) -> *mut PageTable {
        let entry = unsafe { (*parent).entries[idx] };
        if entry & DESC_VALID != 0 {
            if entry & DESC_TABLE_OR_L3_PAGE != 0 {
                // すでに次レベルテーブルが存在する
                return (entry & ADDR_MASK) as *mut PageTable;
            }
            // 既存のブロックディスクリプタを512個の子エントリに分割展開する
            let old_base = (entry & ADDR_MASK) as usize;
            let old_attrs = entry & !ADDR_MASK & !(DESC_VALID | DESC_TABLE_OR_L3_PAGE);
            let child_size = level_block_size / 512;
            let child_is_l3 = child_size == PAGE_SIZE_4K;
            let new_table = self.alloc_table();
            for i in 0..512 {
                let child_pa = (old_base + i * child_size) as u64;
                let type_bits = if child_is_l3 {
                    DESC_VALID | DESC_TABLE_OR_L3_PAGE
                } else {
                    DESC_VALID
                };
                unsafe {
                    (*new_table).entries[i] = child_pa | old_attrs | type_bits;
                }
            }
            unsafe {
                (*parent).entries[idx] =
                    (new_table as usize as u64 & ADDR_MASK) | DESC_VALID | DESC_TABLE_OR_L3_PAGE;
            }
            return new_table;
        }

        let new_table = self.alloc_table();
        unsafe {
            (*parent).entries[idx] =
                (new_table as usize as u64 & ADDR_MASK) | DESC_VALID | DESC_TABLE_OR_L3_PAGE;
        }
        new_table
    }

    fn map_1g_block(&mut self, addr: usize, leaf_attrs: u64) {
        let l0_idx = (addr >> 39) & 0x1FF;
        let l1_idx = (addr >> 30) & 0x1FF;
        let l0_ptr = self.root_l0 as *mut PageTable;
        let l1_ptr = self.ensure_next_table(l0_ptr, l0_idx, 512 * BLOCK_SIZE_1G);
        unsafe {
            Self::install_block(&mut (*l1_ptr).entries[l1_idx], addr, leaf_attrs);
        }
    }

    fn map_2m_block(&mut self, addr: usize, leaf_attrs: u64) {
        let l0_idx = (addr >> 39) & 0x1FF;
        let l1_idx = (addr >> 30) & 0x1FF;
        let l2_idx = (addr >> 21) & 0x1FF;
        let l0_ptr = self.root_l0 as *mut PageTable;
        let l1_ptr = self.ensure_next_table(l0_ptr, l0_idx, 512 * BLOCK_SIZE_1G);
        let l2_ptr = self.ensure_next_table(l1_ptr, l1_idx, BLOCK_SIZE_1G);
        unsafe {
            Self::install_block(&mut (*l2_ptr).entries[l2_idx], addr, leaf_attrs);
        }
    }

    fn install_block(entry: &mut u64, addr: usize, leaf_attrs: u64) {
        let table = DESC_VALID | DESC_TABLE_OR_L3_PAGE;
        assert!(
            *entry & table != table,
            "block would replace page table at {addr:#x}"
        );
        *entry = (addr as u64 & ADDR_MASK) | leaf_attrs | DESC_VALID;
    }

    fn map_4k_page(&mut self, addr: usize, leaf_attrs: u64) {
        let l0_idx = (addr >> 39) & 0x1FF;
        let l1_idx = (addr >> 30) & 0x1FF;
        let l2_idx = (addr >> 21) & 0x1FF;
        let l3_idx = (addr >> 12) & 0x1FF;
        let l0_ptr = self.root_l0 as *mut PageTable;
        let l1_ptr = self.ensure_next_table(l0_ptr, l0_idx, 512 * BLOCK_SIZE_1G);
        let l2_ptr = self.ensure_next_table(l1_ptr, l1_idx, BLOCK_SIZE_1G);
        let l3_ptr = self.ensure_next_table(l2_ptr, l2_idx, BLOCK_SIZE_2M);
        unsafe {
            (*l3_ptr).entries[l3_idx] =
                (addr as u64 & ADDR_MASK) | leaf_attrs | DESC_VALID | DESC_TABLE_OR_L3_PAGE;
        }
    }
}

/// 構築した L0 ページテーブルを使って AArch64 MMU を有効化する
///
/// # Safety
/// - 現在実行中のコード・スタック・テーブル自身が `root_l0` にアイデンティティマップされていること。
/// - EL1 で実行されていること。
#[cfg(target_arch = "aarch64")]
pub unsafe fn enable_mmu_el1(root_l0: &PageTable) {
    let ttbr0 = root_l0 as *const PageTable as u64;

    unsafe {
        let mut mmfr0: u64;
        core::arch::asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack));
        let pa_range = mmfr0 & 0xF;

        // TCR_EL1:
        // - T0SZ = 24 (64 - 24 = 40-bit VA: 0x00_0000_0000 .. 0xFF_FFFF_FFFF = 1TB, Pi 5の0x1F_xxxx_xxxxを含む)
        // - IRGN0 = 0b01 (Inner WBWA), ORGN0 = 0b01 (Outer WBWA), SH0 = 0b11 (Inner Shareable)
        // - TG0 = 0b00 (4KB Granule)
        // - EPD1 = 1 (TTBR1 無効化)
        // - IPS = ID_AA64MMFR0_EL1.PARange
        let tcr: u64 = 24
            | (0b01 << 8)
            | (0b01 << 10)
            | (0b11 << 12)
            | (0b00 << 14)
            | (1 << 23)
            | (pa_range << 32);

        core::arch::asm!(
            "msr mair_el1, {mair}",
            "msr tcr_el1, {tcr}",
            "msr ttbr0_el1, {ttbr0}",
            "dsb ish",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            "mrs {tmp}, sctlr_el1",
            // M (bit 0: MMU enable), C (bit 2: Data cache), I (bit 12: Instruction cache)
            "orr {tmp}, {tmp}, #(1 << 0)",
            "orr {tmp}, {tmp}, #(1 << 2)",
            "orr {tmp}, {tmp}, #(1 << 12)",
            // WXN (bit 19: Write permission implies Execute-Never! ハードウェアによる二重のW^X強制!)
            "orr {tmp}, {tmp}, #(1 << 19)",
            "msr sctlr_el1, {tmp}",
            "dsb sy",
            "isb",
            mair = in(reg) MAIR_EL1_VALUE,
            tcr = in(reg) tcr,
            ttbr0 = in(reg) ttbr0,
            tmp = out(reg) _,
            options(nostack)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "block would replace page table")]
    fn cannot_replace_l2_table() {
        overwrite_page_with_block(BLOCK_SIZE_1G);
    }

    #[test]
    #[should_panic(expected = "block would replace page table")]
    fn cannot_replace_l3_table() {
        overwrite_page_with_block(BLOCK_SIZE_2M);
    }

    fn overwrite_page_with_block(size: usize) {
        let mut root = PageTable::zeroed();
        let mut pool = alloc::vec![PageTable::zeroed(); 4];
        let mut builder = StaticPageTableBuilder::new(&mut root, &mut pool);
        let page = MemoryRegion {
            phys_start: 0x4000_0000,
            size: PAGE_SIZE_4K,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::KernelExecOnly,
        };
        builder.map_identity_region(page);
        builder.map_identity_region(MemoryRegion {
            size,
            perm: PagePerm::ReadWriteNoExec,
            ..page
        });
    }

    #[test]
    fn test_wx_permissions_and_table_splitting() {
        // W^X 不変条件の確認: 実行可能なら必ず AP_RO (bit 7 == 1) であり、RW なら必ず PXN|UXN が立つ
        let exec_bits = PagePerm::KernelExecOnly.descriptor_bits();
        assert_ne!(exec_bits & (0b10 << 6), 0, "Exec page must be Read-Only");
        assert_eq!(exec_bits & (1 << 53), 0, "Exec page allows EL1 execution");

        let rw_bits = PagePerm::ReadWriteNoExec.descriptor_bits();
        assert_ne!(rw_bits & (1 << 53), 0, "Writable page must set PXN");
        assert_ne!(rw_bits & (1 << 54), 0, "Writable page must set UXN");

        let mut root = PageTable::zeroed();
        let mut pool = alloc::vec![PageTable::zeroed(); 16];
        let mut builder = StaticPageTableBuilder::new(&mut root, &mut pool);

        // 2MB領域をRWでマップしたあと、先頭8KBだけをRX（コード領域）に上書き細分化するテスト
        builder.map_identity_region(MemoryRegion {
            phys_start: 0x4000_0000,
            size: BLOCK_SIZE_2M,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::ReadWriteNoExec,
        });
        builder.map_identity_region(MemoryRegion {
            phys_start: 0x4000_0000,
            size: 2 * PAGE_SIZE_4K,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::KernelExecOnly,
        });

        assert!(builder.tables_used() >= 3);
    }
}
