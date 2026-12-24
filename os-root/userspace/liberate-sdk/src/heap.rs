//! User-Space 32 KiB NX Heap 可回收 Free-List 配置器（`#![no_std]`）

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::syscall::{USER_ABI_HEAP_SIZE, USER_ABI_HEAP_VADDR};

const MAX_FREE_SLOTS: usize = 128;
const MIN_BLOCK_ALIGN: usize = 8;

#[derive(Copy, Clone)]
struct FreeSlot {
    offset: usize,
    size: usize,
    active: bool,
}

impl FreeSlot {
    const fn empty() -> Self {
        Self {
            offset: 0,
            size: 0,
            active: false,
        }
    }
}

pub struct UserArenaAllocator {
    base: usize,
    capacity: usize,
    lock: AtomicBool,
    bump_offset: AtomicUsize,
    reclaimed_bytes: AtomicUsize,
    free_slots: UnsafeCell<[FreeSlot; MAX_FREE_SLOTS]>,
}

// SAFETY: 所有對 free_slots 的讀寫皆受 lock (AtomicBool) 互斥保護
unsafe impl Sync for UserArenaAllocator {}

impl UserArenaAllocator {
    pub const fn new(base: usize, capacity: usize) -> Self {
        Self {
            base,
            capacity,
            lock: AtomicBool::new(false),
            bump_offset: AtomicUsize::new(0),
            reclaimed_bytes: AtomicUsize::new(0),
            free_slots: UnsafeCell::new([FreeSlot::empty(); MAX_FREE_SLOTS]),
        }
    }

    pub const fn default_sandbox_heap() -> Self {
        Self::new(USER_ABI_HEAP_VADDR as usize, USER_ABI_HEAP_SIZE as usize)
    }

    #[inline]
    fn acquire(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn release(&self) {
        self.lock.store(false, Ordering::Release);
    }

    pub fn used_bytes(&self) -> usize {
        let bumped = self.bump_offset.load(Ordering::Acquire).min(self.capacity);
        let reclaimed = self.reclaimed_bytes.load(Ordering::Acquire).min(bumped);
        bumped.saturating_sub(reclaimed)
    }

    pub fn remaining_bytes(&self) -> usize {
        self.capacity.saturating_sub(self.used_bytes())
    }

    pub fn reset(&self) {
        self.acquire();
        self.bump_offset.store(0, Ordering::Release);
        self.reclaimed_bytes.store(0, Ordering::Release);
        unsafe {
            let slots = &mut *self.free_slots.get();
            for s in slots.iter_mut() {
                *s = FreeSlot::empty();
            }
        }
        self.release();
    }

    fn insert_free_slot_locked(
        &self,
        slots: &mut [FreeSlot; MAX_FREE_SLOTS],
        offset: usize,
        size: usize,
    ) {
        if size < MIN_BLOCK_ALIGN {
            return;
        }
        let mut start = offset;
        let mut end = offset.saturating_add(size);
        let mut cur_rec = self.reclaimed_bytes.load(Ordering::Relaxed);

        // 雙向合併所有與 [start, end) 相鄰的空閒槽，徹底消除碎片與槽位爆滿
        loop {
            let mut merged = false;
            for slot in slots.iter_mut() {
                if !slot.active {
                    continue;
                }
                let s_start = slot.offset;
                let s_end = slot.offset.saturating_add(slot.size);
                if s_end == start {
                    start = s_start;
                    cur_rec = cur_rec.saturating_sub(slot.size);
                    *slot = FreeSlot::empty();
                    merged = true;
                } else if end == s_start {
                    end = s_end;
                    cur_rec = cur_rec.saturating_sub(slot.size);
                    *slot = FreeSlot::empty();
                    merged = true;
                }
            }
            if !merged {
                break;
            }
        }

        let bump = self.bump_offset.load(Ordering::Relaxed);
        if end >= bump && start <= bump {
            self.reclaimed_bytes.store(cur_rec, Ordering::Release);
            self.bump_offset.store(start, Ordering::Release);
            return;
        }

        let merged_size = end.saturating_sub(start);
        for slot in slots.iter_mut() {
            if !slot.active {
                slot.offset = start;
                slot.size = merged_size;
                slot.active = true;
                cur_rec = cur_rec.saturating_add(merged_size);
                self.reclaimed_bytes.store(cur_rec, Ordering::Release);
                return;
            }
        }
        self.reclaimed_bytes.store(cur_rec, Ordering::Release);
    }

    pub fn try_alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        if size == 0 {
            return core::ptr::without_provenance_mut(self.base.max(1));
        }
        let align = layout.align().max(MIN_BLOCK_ALIGN);
        let alloc_size = match size.checked_add(MIN_BLOCK_ALIGN - 1) {
            Some(v) => v & !(MIN_BLOCK_ALIGN - 1),
            None => return core::ptr::null_mut(),
        };

        self.acquire();
        let res = unsafe {
            let slots = &mut *self.free_slots.get();
            let mut found: Option<(usize, usize, usize, usize)> = None;
            for (idx, slot) in slots.iter().enumerate() {
                if !slot.active {
                    continue;
                }
                let start = match slot.offset.checked_add(align - 1) {
                    Some(v) => v & !(align - 1),
                    None => continue,
                };
                let end = match start.checked_add(alloc_size) {
                    Some(e) => e,
                    None => continue,
                };
                let slot_end = slot.offset.saturating_add(slot.size);
                if end <= slot_end {
                    found = Some((idx, slot.offset, slot.size, start));
                    break;
                }
            }

            if let Some((idx, orig_off, orig_sz, start)) = found {
                let orig_end = orig_off.saturating_add(orig_sz);
                let end = start.saturating_add(alloc_size);
                slots[idx] = FreeSlot::empty();
                let cur_rec = self.reclaimed_bytes.load(Ordering::Relaxed);
                self.reclaimed_bytes
                    .store(cur_rec.saturating_sub(orig_sz), Ordering::Release);

                let front_pad = start.saturating_sub(orig_off);
                let rem_after = orig_end.saturating_sub(end);
                if front_pad >= MIN_BLOCK_ALIGN {
                    self.insert_free_slot_locked(slots, orig_off, front_pad);
                }
                if rem_after >= MIN_BLOCK_ALIGN {
                    self.insert_free_slot_locked(slots, end, rem_after);
                }
                core::ptr::without_provenance_mut(self.base.wrapping_add(start))
            } else {
                let cur = self.bump_offset.load(Ordering::Relaxed);
                let aligned = match cur.checked_add(align - 1) {
                    Some(v) => v & !(align - 1),
                    None => {
                        self.release();
                        return core::ptr::null_mut();
                    }
                };
                match aligned.checked_add(alloc_size) {
                    Some(next) if next <= self.capacity => {
                        self.bump_offset.store(next, Ordering::Release);
                        core::ptr::without_provenance_mut(self.base.wrapping_add(aligned))
                    }
                    _ => core::ptr::null_mut(),
                }
            }
        };
        self.release();
        res
    }

    pub fn try_dealloc(&self, ptr: *mut u8, layout: Layout) {
        let addr = ptr.addr();
        let size = layout.size();
        if size == 0 || addr < self.base {
            return;
        }
        let offset = addr - self.base;
        if offset >= self.capacity {
            return;
        }
        let aligned_size = (size.saturating_add(MIN_BLOCK_ALIGN - 1)) & !(MIN_BLOCK_ALIGN - 1);

        self.acquire();
        unsafe {
            let slots = &mut *self.free_slots.get();
            self.insert_free_slot_locked(slots, offset, aligned_size);
        }
        self.release();
    }
}

unsafe impl GlobalAlloc for UserArenaAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.try_alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.try_dealloc(ptr, layout);
    }
}

#[cfg(target_os = "none")]
#[global_allocator]
static LIBERATE_USER_HEAP: UserArenaAllocator = UserArenaAllocator::default_sandbox_heap();

pub fn heap_used_bytes() -> usize {
    #[cfg(target_os = "none")]
    {
        LIBERATE_USER_HEAP.used_bytes()
    }
    #[cfg(not(target_os = "none"))]
    {
        0
    }
}

pub const fn heap_capacity_bytes() -> usize {
    USER_ABI_HEAP_SIZE as usize
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_heap_coalescing_and_fragmentation_stress() {
        let mut backing = alloc::vec![0u8; 32 * 1024];
        let arena = UserArenaAllocator::new(backing.as_mut_ptr() as usize, backing.len());

        let l_small = Layout::from_size_align(16, 8).unwrap();
        let l_mid = Layout::from_size_align(24, 8).unwrap();
        let l_big = Layout::from_size_align(4096, 8).unwrap();

        // 模擬 NotePad 每幀交錯 alloc/drop 與 IME 預組字重配，超過舊 64 槽上限仍零洩漏
        for _ in 0..500 {
            let p1 = arena.try_alloc(l_small);
            let p2 = arena.try_alloc(l_mid);
            let p3 = arena.try_alloc(l_small);
            assert!(!p1.is_null() && !p2.is_null() && !p3.is_null());
            arena.try_dealloc(p2, l_mid);
            arena.try_dealloc(p1, l_small);
            arena.try_dealloc(p3, l_small);
            assert_eq!(arena.used_bytes(), 0);
        }

        // 確認雙向合併後仍能配置大塊 VFS/信箱連續緩衝區
        let mut ptrs = alloc::vec::Vec::new();
        for _ in 0..90 {
            let p = arena.try_alloc(l_small);
            assert!(!p.is_null());
            ptrs.push(p);
        }
        for i in (0..ptrs.len()).step_by(2) {
            arena.try_dealloc(ptrs[i], l_small);
        }
        for i in (1..ptrs.len()).step_by(2) {
            arena.try_dealloc(ptrs[i], l_small);
        }
        assert_eq!(arena.used_bytes(), 0);

        let big = arena.try_alloc(l_big);
        assert!(!big.is_null());
        arena.try_dealloc(big, l_big);
        assert_eq!(arena.used_bytes(), 0);
    }
}
