use crate::sync::SpinMutex;
use core::alloc::{GlobalAlloc, Layout};
use core::mem::{align_of, size_of};
use core::ptr::{self, NonNull};

const MIN_BLOCK_ALIGN: usize = 16;

#[repr(C, align(16))]
struct FreeNode {
    size: usize,
    next: Option<NonNull<FreeNode>>,
}

const MIN_BLOCK_SIZE: usize = {
    let s = size_of::<FreeNode>();
    if s < MIN_BLOCK_ALIGN {
        MIN_BLOCK_ALIGN
    } else {
        (s + MIN_BLOCK_ALIGN - 1) & !(MIN_BLOCK_ALIGN - 1)
    }
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeapStats {
    pub total_bytes: usize,
    pub used_bytes: usize,
    pub peak_used_bytes: usize,
    pub active_allocations: usize,
}

struct FreeListInner {
    head: Option<NonNull<FreeNode>>,
    total_bytes: usize,
    used_bytes: usize,
    peak_used_bytes: usize,
    active_allocations: usize,
    initialized: bool,
}

unsafe impl Send for FreeListInner {}

impl FreeListInner {
    const fn new() -> Self {
        Self {
            head: None,
            total_bytes: 0,
            used_bytes: 0,
            peak_used_bytes: 0,
            active_allocations: 0,
            initialized: false,
        }
    }

    unsafe fn init(&mut self, heap_start: usize, heap_size: usize) {
        assert!(!self.initialized, "Heap already initialized");
        let aligned_start = align_up(heap_start, MIN_BLOCK_ALIGN);
        let end = heap_start.saturating_add(heap_size) & !(MIN_BLOCK_ALIGN - 1);
        assert!(end > aligned_start + MIN_BLOCK_SIZE, "Heap region too small");

        let usable_size = end - aligned_start;
        let node_ptr = aligned_start as *mut FreeNode;
        unsafe {
            node_ptr.write(FreeNode {
                size: usable_size,
                next: None,
            });
        }
        self.head = NonNull::new(node_ptr);
        self.total_bytes = usable_size;
        self.used_bytes = 0;
        self.peak_used_bytes = 0;
        self.active_allocations = 0;
        self.initialized = true;
    }

    fn normalize_layout(layout: Layout) -> Option<(usize, usize)> {
        let align = layout.align().max(MIN_BLOCK_ALIGN);
        let size = layout.size().max(MIN_BLOCK_SIZE);
        let rounded_size = align_up_checked(size, MIN_BLOCK_ALIGN)?;
        Some((rounded_size, align))
    }

    unsafe fn allocate(&mut self, layout: Layout) -> *mut u8 {
        if !self.initialized {
            return ptr::null_mut();
        }
        let Some((req_size, req_align)) = Self::normalize_layout(layout) else {
            return ptr::null_mut();
        };

        let mut prev: Option<NonNull<FreeNode>> = None;
        let mut current = self.head;

        while let Some(node_nn) = current {
            let node_addr = node_nn.as_ptr() as usize;
            let node = unsafe { node_nn.as_ref() };
            let node_size = node.size;
            let node_end = node_addr + node_size;
            let next_node = node.next;

            // 先頭をアラインするか、手前に少なくとも MIN_BLOCK_SIZE の空きノードを残してアラインする
            let mut alloc_start = align_up(node_addr, req_align);
            if alloc_start > node_addr && (alloc_start - node_addr) < MIN_BLOCK_SIZE {
                alloc_start = align_up(node_addr + MIN_BLOCK_SIZE, req_align);
            }

            if let Some(alloc_end) = alloc_start.checked_add(req_size)
                && alloc_end <= node_end
            {
                let front_rem = alloc_start - node_addr;
                let mut back_rem = node_end - alloc_end;

                // 後ろの余りが MIN_BLOCK_SIZE 未満なら割り当てブロックに含める
                let actual_alloc_size = if back_rem > 0 && back_rem < MIN_BLOCK_SIZE {
                    let merged = req_size + back_rem;
                    back_rem = 0;
                    merged
                } else {
                    req_size
                };
                let actual_alloc_end = alloc_start + actual_alloc_size;

                let back_node = if back_rem >= MIN_BLOCK_SIZE {
                    let back_ptr = actual_alloc_end as *mut FreeNode;
                    unsafe {
                        back_ptr.write(FreeNode {
                            size: back_rem,
                            next: next_node,
                        });
                    }
                    NonNull::new(back_ptr)
                } else {
                    next_node
                };

                let replacement = if front_rem >= MIN_BLOCK_SIZE {
                    let front_ptr = node_addr as *mut FreeNode;
                    unsafe {
                        front_ptr.write(FreeNode {
                            size: front_rem,
                            next: back_node,
                        });
                    }
                    NonNull::new(front_ptr)
                } else {
                    back_node
                };

                match prev {
                    Some(mut p) => unsafe { p.as_mut().next = replacement },
                    None => self.head = replacement,
                }

                self.used_bytes += actual_alloc_size;
                if self.used_bytes > self.peak_used_bytes {
                    self.peak_used_bytes = self.used_bytes;
                }
                self.active_allocations += 1;

                return alloc_start as *mut u8;
            }

            prev = current;
            current = next_node;
        }

        ptr::null_mut()
    }

    unsafe fn deallocate(&mut self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || !self.initialized {
            return;
        }
        let (mut block_size, _) =
            Self::normalize_layout(layout).expect("deallocate layout must be valid");
        let block_addr = ptr as usize;

        // アドレス昇順リスト内の挿入位置を探索
        let mut prev: Option<NonNull<FreeNode>> = None;
        let mut current = self.head;

        while let Some(node_nn) = current {
            if (node_nn.as_ptr() as usize) > block_addr {
                break;
            }
            prev = current;
            current = unsafe { node_nn.as_ref().next };
        }

        // 以前の allocate 時に末尾の端数（< MIN_BLOCK_SIZE）を吸収していた場合の補正
        // ただし他の割り当て中ブロックとは決して重ならないため、直後の空きブロックとの隙間が
        // MIN_BLOCK_SIZE 未満になることは通常ない（すべて MIN_BLOCK_ALIGN 単位）
        if let Some(next_nn) = current {
            let next_addr = next_nn.as_ptr() as usize;
            let gap = next_addr.saturating_sub(block_addr + block_size);
            if gap > 0 && gap < MIN_BLOCK_SIZE {
                block_size += gap;
            }
        }

        self.used_bytes = self.used_bytes.saturating_sub(block_size);
        self.active_allocations = self.active_allocations.saturating_sub(1);

        // 新規ノードを作成（後続と隣接していれば即時結合）
        let mut merged_size = block_size;
        let mut merged_next = current;

        if let Some(next_nn) = current {
            let next_addr = next_nn.as_ptr() as usize;
            if block_addr + merged_size == next_addr {
                let next_ref = unsafe { next_nn.as_ref() };
                merged_size += next_ref.size;
                merged_next = next_ref.next;
            }
        }

        // 直前の空きノードと隣接していれば前方に結合
        if let Some(mut prev_nn) = prev {
            let prev_addr = prev_nn.as_ptr() as usize;
            let prev_ref = unsafe { prev_nn.as_mut() };
            if prev_addr + prev_ref.size == block_addr {
                prev_ref.size += merged_size;
                prev_ref.next = merged_next;
                return;
            }
        }

        let new_ptr = block_addr as *mut FreeNode;
        debug_assert_eq!(block_addr % align_of::<FreeNode>(), 0);
        unsafe {
            new_ptr.write(FreeNode {
                size: merged_size,
                next: merged_next,
            });
        }
        let new_nn = NonNull::new(new_ptr);
        match prev {
            Some(mut prev_nn) => unsafe { prev_nn.as_mut().next = new_nn },
            None => self.head = new_nn,
        }
    }

    fn stats(&self) -> HeapStats {
        HeapStats {
            total_bytes: self.total_bytes,
            used_bytes: self.used_bytes,
            peak_used_bytes: self.peak_used_bytes,
            active_allocations: self.active_allocations,
        }
    }
}

/// 自前実装のアドレス昇順・隣接自動結合型（Coalescing）ヒープアロケータ
pub struct FreeListAllocator {
    inner: SpinMutex<FreeListInner>,
}

impl FreeListAllocator {
    pub const fn new() -> Self {
        Self {
            inner: SpinMutex::new(FreeListInner::new()),
        }
    }

    /// 指定された物理/仮想メモリ範囲をヒープとして初期化する
    ///
    /// # Safety
    /// `heap_start..heap_start + heap_size` が有効かつ排他的な読み書き可能メモリ領域であること。
    pub unsafe fn init(&self, heap_start: usize, heap_size: usize) {
        unsafe {
            self.inner.lock().init(heap_start, heap_size);
        }
    }

    pub fn stats(&self) -> HeapStats {
        self.inner.lock().stats()
    }
}

impl Default for FreeListAllocator {
    fn default() -> Self {
        Self::new()
    }
}

unsafe impl GlobalAlloc for FreeListAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { self.inner.lock().allocate(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { self.inner.lock().deallocate(ptr, layout) }
    }
}

#[inline]
const fn align_up(addr: usize, align: usize) -> usize {
    (addr + align - 1) & !(align - 1)
}

#[inline]
const fn align_up_checked(addr: usize, align: usize) -> Option<usize> {
    match addr.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(4096))]
    struct AlignedBuf([u8; 65536]);

    #[test]
    fn test_alloc_dealloc_and_coalesce() {
        let mut backing = AlignedBuf([0u8; 65536]);
        let allocator = FreeListAllocator::new();
        unsafe {
            allocator.init(backing.0.as_mut_ptr() as usize, backing.0.len());
        }
        let initial_total = allocator.stats().total_bytes;
        assert_eq!(initial_total, 65536);

        let l1 = Layout::from_size_align(128, 16).unwrap();
        let l2 = Layout::from_size_align(4096, 4096).unwrap();
        let l3 = Layout::from_size_align(500, 8).unwrap();

        unsafe {
            let p1 = allocator.alloc(l1);
            assert!(!p1.is_null());
            let p2 = allocator.alloc(l2);
            assert!(!p2.is_null());
            assert_eq!((p2 as usize) % 4096, 0);
            let p3 = allocator.alloc(l3);
            assert!(!p3.is_null());

            assert_eq!(allocator.stats().active_allocations, 3);
            assert!(allocator.stats().used_bytes >= 128 + 4096 + 500);

            // 逆順・ランダム順で解放して全ブロックが1つに再結合されることを確認
            allocator.dealloc(p2, l2);
            allocator.dealloc(p1, l1);
            allocator.dealloc(p3, l3);

            assert_eq!(allocator.stats().active_allocations, 0);
            assert_eq!(allocator.stats().used_bytes, 0);

            // 全結合されていればヒープ全体サイズを丸ごと1回で確保できる
            let full = Layout::from_size_align(initial_total, 16).unwrap();
            let p_full = allocator.alloc(full);
            assert!(!p_full.is_null());
            allocator.dealloc(p_full, full);
        }
    }
}
