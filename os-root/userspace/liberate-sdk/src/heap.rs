//! User-Space 32 KiB NX Heap 可回收 Free-List 配置器（`#![no_std]`）

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::syscall::{USER_ABI_HEAP_SIZE, USER_ABI_HEAP_VADDR};

const MAX_FREE_SLOTS: usize = 64;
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

    pub fn try_alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        if size == 0 {
            return core::ptr::without_provenance_mut(self.base.max(1));
        }
        let align = layout.align().max(MIN_BLOCK_ALIGN);
        let alloc_size = (size + (MIN_BLOCK_ALIGN - 1)) & !(MIN_BLOCK_ALIGN - 1);

        self.acquire();
        let res = unsafe {
            let slots = &mut *self.free_slots.get();
            let mut found: Option<usize> = None;
            for slot in slots.iter_mut() {
                if !slot.active {
                    continue;
                }
                let start = (slot.offset + align - 1) & !(align - 1);
                let end = match start.checked_add(alloc_size) {
                    Some(e) => e,
                    None => continue,
                };
                let slot_end = slot.offset.saturating_add(slot.size);
                if end <= slot_end {
                    let rem_after = slot_end - end;
                    let taken = (end - slot.offset).min(slot.size);
                    if rem_after >= MIN_BLOCK_ALIGN {
                        slot.offset = end;
                        slot.size = rem_after;
                    } else {
                        *slot = FreeSlot::empty();
                    }
                    let cur_rec = self.reclaimed_bytes.load(Ordering::Relaxed);
                    self.reclaimed_bytes
                        .store(cur_rec.saturating_sub(taken), Ordering::Release);
                    found = Some(start);
                    break;
                }
            }

            if let Some(off) = found {
                core::ptr::without_provenance_mut(self.base.wrapping_add(off))
            } else {
                let cur = self.bump_offset.load(Ordering::Relaxed);
                let aligned = (cur + align - 1) & !(align - 1);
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
        let aligned_size = (size + (MIN_BLOCK_ALIGN - 1)) & !(MIN_BLOCK_ALIGN - 1);

        self.acquire();
        unsafe {
            let mut bump = self.bump_offset.load(Ordering::Relaxed);
            if offset.saturating_add(aligned_size) >= bump && offset <= bump {
                bump = offset;
                let slots = &mut *self.free_slots.get();
                // 持續將尾端相鄰的空閒槽合回 bump_offset，消除尾端碎片
                loop {
                    let mut merged = false;
                    for slot in slots.iter_mut() {
                        if slot.active && slot.offset.saturating_add(slot.size) == bump {
                            bump = slot.offset;
                            let freed_sz = slot.size;
                            *slot = FreeSlot::empty();
                            let cur_rec = self.reclaimed_bytes.load(Ordering::Relaxed);
                            self.reclaimed_bytes
                                .store(cur_rec.saturating_sub(freed_sz), Ordering::Release);
                            merged = true;
                        }
                    }
                    if !merged {
                        break;
                    }
                }
                self.bump_offset.store(bump, Ordering::Release);
            } else {
                let slots = &mut *self.free_slots.get();
                for slot in slots.iter_mut() {
                    if !slot.active {
                        slot.offset = offset;
                        slot.size = aligned_size;
                        slot.active = true;
                        let cur_rec = self.reclaimed_bytes.load(Ordering::Relaxed);
                        self.reclaimed_bytes
                            .store(cur_rec.saturating_add(aligned_size), Ordering::Release);
                        break;
                    }
                }
            }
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
