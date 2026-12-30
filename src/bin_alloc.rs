//! The global allocator of the `qld` binary (not of the library: a
//! `qld::link` call runs in its caller's process, with its caller's
//! allocator).
//!
//! # Why
//!
//! A link allocates a few hundred megabytes in a burst, from every thread
//! at once, and frees all of it at exit. glibc's `malloc` with its
//! defaults is made for long-running programs: each thread's arena grows
//! 128 KiB at a time, every growth an `mprotect` that takes the address
//! space's lock for writing, blocks above 128 KiB are separate mappings
//! that `free` unmaps (a TLB shootdown on every core running a thread),
//! and freed memory is handed back to the kernel, which faults it in
//! again on the next allocation. A clang link made about 12,000 `mprotect`
//! calls and 80,000 page faults that way. The binary used to widen glibc's
//! `M_TOP_PAD` and `M_TRIM_THRESHOLD` with `mallopt`, which needed FFI into
//! libc and did nothing in the fullrust release builds, which have no
//! glibc.
//!
//! # How
//!
//! Memory comes from the system through `oscall` alone, in large steps,
//! and is never given back while the process runs:
//!
//! - **Arena.** One large reservation of address space (64 GiB on 64-bit
//!   targets, smaller ones if that is refused), committed 64 MiB at a time
//!   as it is used: a few dozen system calls for a whole link. Blocks are
//!   carved from it in order and never returned to it. When it is full,
//!   another reservation is made; the ranges of all of them are kept in a
//!   fixed table, which is how [`Allocator`] tells its blocks from the
//!   system allocator's.
//! - **Small blocks** (up to 256 KiB) are sorted into 52 size classes:
//!   multiples of 16 bytes up to 128, then four classes per power of two.
//!   Each of 64 shards has a free list per class and a 2 MiB piece of the
//!   arena to carve new blocks from. A thread uses the shard its stack
//!   address hashes to (no thread-local storage, which could allocate on
//!   some targets), or the next free one if that is busy, so threads
//!   rarely meet on a lock. A block of a class is aligned to the largest
//!   power of two dividing the class size (at most 4 KiB): a request with a
//!   larger alignment takes a larger class.
//! - **Large blocks** come from the arena directly, page aligned, their
//!   length rounded up to the same four classes per power of two (the
//!   untouched tail of a block costs address space only). Freed, they go
//!   to a free list per class. Beyond 512 MiB of free large blocks, the
//!   pages of a freed block but its first are decommitted, and committed
//!   again when the block is reused, so that memory freed early can serve
//!   later allocations of other sizes and peak memory does not grow
//!   without bound.
//! - A block that grows (`realloc`) stays where it is if its class still
//!   holds it, or if it is the last block carved from the arena.
//!
//! Every class is computed from the `Layout` alone, so a block needs no
//! header. Nothing here depends on addresses in a way the link could
//! observe: the output does not change with the allocator.
//!
//! When the system refuses memory (no reservation can be made, the table
//! is full, a commit fails), the request goes to [`System`] instead, and
//! that block is freed there too. `QLD_SYSTEM_ALLOC=1` in the environment
//! sends every allocation made after `main` starts to [`System`], for
//! debugging and comparison; blocks allocated before still return here.
//! On targets `oscall` cannot reserve memory on, everything goes to
//! [`System`].

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering};

/// The binary's global allocator: see the [module documentation](self).
pub struct Allocator;

/// Set by [`configure`] when `QLD_SYSTEM_ALLOC` asks for the system
/// allocator.
static SYSTEM_ONLY: AtomicBool = AtomicBool::new(false);

/// Reads `QLD_SYSTEM_ALLOC` from the environment: any value but empty or
/// `0` sends every later allocation to the system allocator. Called once,
/// first thing in `main`.
pub fn configure() {
    if std::env::var_os("QLD_SYSTEM_ALLOC").is_some_and(|value| !value.is_empty() && value != "0") {
        SYSTEM_ONLY.store(true, Ordering::Relaxed);
    }
}

// SAFETY: every block returned is either one `pool` hands out (at least
// `layout.size()` bytes aligned to `layout.align()`, used by nobody else
// until freed) or one `System` returns. `pool::owns` tells them apart by
// address alone, so each is freed and reallocated by the allocator that
// made it.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !SYSTEM_ONLY.load(Ordering::Relaxed)
            && let Some(ptr) = pool::alloc(layout, false)
        {
            return ptr;
        }
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if !SYSTEM_ONLY.load(Ordering::Relaxed)
            && let Some(ptr) = pool::alloc(layout, true)
        {
            return ptr;
        }
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if pool::owns(ptr) {
            // SAFETY: the caller's contract: `ptr` is a live block of ours,
            // allocated with `layout`.
            unsafe { pool::dealloc(ptr, layout) }
        } else {
            // SAFETY: not ours, so `System` allocated it, with `layout`.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !pool::owns(ptr) {
            // SAFETY: not ours, so `System` allocated it, with `layout`.
            return unsafe { System.realloc(ptr, layout, new_size) };
        }
        // SAFETY: the caller's contract: `new_size`, rounded up to the
        // alignment, does not overflow `isize`.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: `ptr` is a live block of ours, allocated with `layout`.
        if unsafe { pool::resize_in_place(ptr, layout, new_layout) } {
            return ptr;
        }
        // SAFETY: `new_layout` has the caller's alignment and a size the
        // caller vouches for.
        let new = unsafe { self.alloc(new_layout) };
        if !new.is_null() {
            // SAFETY: both blocks hold at least the smaller size, and a
            // fresh block does not overlap a live one. The old block is
            // ours and was allocated with `layout`.
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                pool::dealloc(ptr, layout);
            }
        }
        new
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "fullrust",
    target_os = "macos",
    windows
))]
mod pool {
    use std::alloc::Layout;
    use std::cell::UnsafeCell;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use oscall::mem::{self, Protection};

    /// Size classes up to 256 KiB, served from the shards.
    const SMALL_CLASSES: usize = 52;
    /// All the classes a `Layout` can need: four per power of two up to
    /// `2^(BITS - 1)`.
    const CLASSES: usize = 8 + 4 * (usize::BITS as usize - 8);
    /// The largest alignment a small block is carved at.
    const SMALL_ALIGN_MAX: usize = 4096;
    /// What a shard takes from the arena at a time.
    const CHUNK: usize = 2 << 20;
    /// Shards of small blocks.
    const SHARDS: usize = 64;
    /// Free large blocks kept committed; beyond, freed blocks are
    /// decommitted.
    #[cfg(target_pointer_width = "64")]
    const RETAIN: usize = 512 << 20;
    #[cfg(not(target_pointer_width = "64"))]
    const RETAIN: usize = 64 << 20;
    /// How far ahead of use the arena commits.
    #[cfg(target_pointer_width = "64")]
    const COMMIT_STEP: usize = 64 << 20;
    #[cfg(not(target_pointer_width = "64"))]
    const COMMIT_STEP: usize = 8 << 20;
    /// Reservation sizes tried in turn, largest first.
    #[cfg(target_pointer_width = "64")]
    const RESERVE_SIZES: [usize; 6] = [64 << 30, 16 << 30, 4 << 30, 1 << 30, 256 << 20, 64 << 20];
    #[cfg(not(target_pointer_width = "64"))]
    const RESERVE_SIZES: [usize; 4] = [256 << 20, 64 << 20, 16 << 20, 4 << 20];
    /// Reservations [`owns`] knows about; when they are all used, new
    /// memory comes from the system allocator.
    const MAX_RESERVATIONS: usize = 64;

    /// The size class of a block of `size` bytes: `(size - 1) / 16` up to
    /// 128 bytes, then four classes per power of two. Never more than
    /// `CLASSES - 1` for a size up to `2^(BITS - 1)`.
    pub(super) fn class_of(size: usize) -> usize {
        let size = size.max(1);
        if size <= 128 {
            return (size - 1) >> 4;
        }
        // `size - 1 >= 128`, so `k >= 7`, and `size` is in `(2^k, 2^(k+1)]`.
        let k = (usize::BITS - 1 - (size - 1).leading_zeros()) as usize;
        let base = 1usize << k;
        let step = base >> 2;
        let index = (size - base).div_ceil(step);
        8 + (k - 7) * 4 + index - 1
    }

    /// The size of the blocks of a class, or `None` past the last class.
    pub(super) fn class_size(class: usize) -> Option<usize> {
        if class < 8 {
            return Some(16 * (class + 1));
        }
        if class >= CLASSES {
            return None;
        }
        let k = 7 + (class - 8) / 4;
        let index = (class - 8) % 4 + 1;
        (1usize << k).checked_add(index << (k - 2))
    }

    /// The alignment of the blocks of a small class.
    fn class_align(class: usize) -> usize {
        class_size(class).map_or(SMALL_ALIGN_MAX, |size| {
            (1usize << size.trailing_zeros()).min(SMALL_ALIGN_MAX)
        })
    }

    /// The class of the blocks `layout` is served from. Small classes are
    /// below `SMALL_CLASSES`.
    pub(super) fn class_for(layout: Layout) -> usize {
        let align = layout.align();
        // A block aligned to `align` is at least that large.
        let class = class_of(layout.size().max(align));
        if align > SMALL_ALIGN_MAX {
            return class.max(SMALL_CLASSES);
        }
        // Powers of two are classes, so this stops at the next one.
        let mut class = class;
        while class < SMALL_CLASSES && class_align(class) < align {
            class += 1;
        }
        class
    }

    /// A lock that spins: critical sections here are a few instructions,
    /// or one system call when memory runs out.
    struct SpinLock(AtomicBool);

    impl SpinLock {
        const fn new() -> Self {
            Self(AtomicBool::new(false))
        }

        fn try_lock(&self) -> bool {
            !self.0.load(Ordering::Relaxed)
                && self
                    .0
                    .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
        }

        fn lock(&self) {
            let mut spins = 0u32;
            while !self.try_lock() {
                spins = spins.wrapping_add(1);
                if spins.is_multiple_of(64) {
                    std::thread::yield_now();
                } else {
                    std::hint::spin_loop();
                }
            }
        }

        fn unlock(&self) {
            self.0.store(false, Ordering::Release);
        }
    }

    /// Data behind a [`SpinLock`].
    struct Locked<T> {
        lock: SpinLock,
        data: UnsafeCell<T>,
    }

    // SAFETY: `data` is only reached through `with`, which holds the lock;
    // what it holds (pointers to memory of this process) may move between
    // threads.
    unsafe impl<T> Sync for Locked<T> {}

    impl<T> Locked<T> {
        const fn new(data: T) -> Self {
            Self {
                lock: SpinLock::new(),
                data: UnsafeCell::new(data),
            }
        }

        /// Runs `f` on the data, holding the lock.
        fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            self.lock.lock();
            // SAFETY: the lock is held, so this is the only reference.
            let result = f(unsafe { &mut *self.data.get() });
            self.lock.unlock();
            result
        }
    }

    // ---- The arena -------------------------------------------------------

    /// The reservation blocks are carved from.
    struct Arena {
        base: *mut u8,
        /// Bytes carved so far.
        used: usize,
        /// Bytes committed so far.
        committed: usize,
        /// Bytes reserved.
        len: usize,
    }

    static ARENA: Locked<Arena> = Locked::new(Arena {
        base: ptr::null_mut(),
        used: 0,
        committed: 0,
        len: 0,
    });

    /// The address ranges of every reservation made, `[start, end)`; the
    /// first `RESERVED_COUNT` entries are set.
    static RESERVED: [(AtomicUsize, AtomicUsize); MAX_RESERVATIONS] =
        [const { (AtomicUsize::new(0), AtomicUsize::new(0)) }; MAX_RESERVATIONS];
    static RESERVED_COUNT: AtomicUsize = AtomicUsize::new(0);

    /// Whether `ptr` lies in a reservation of this allocator.
    pub(super) fn owns(ptr: *mut u8) -> bool {
        let addr = ptr.addr();
        let count = RESERVED_COUNT.load(Ordering::Acquire).min(MAX_RESERVATIONS);
        RESERVED.iter().take(count).any(|(start, end)| {
            (start.load(Ordering::Relaxed)..end.load(Ordering::Relaxed)).contains(&addr)
        })
    }

    fn round_up(value: usize, to: usize) -> Option<usize> {
        value.checked_next_multiple_of(to)
    }

    /// Padding that brings `addr` up to a multiple of `align`, a power of
    /// two.
    fn pad_to(addr: usize, align: usize) -> usize {
        addr.wrapping_neg() & (align - 1)
    }

    impl Arena {
        /// Carves `len` bytes aligned to `align` (a power of two), committed
        /// and never handed out before, so reading as zero.
        fn carve(&mut self, len: usize, align: usize) -> Option<*mut u8> {
            if let Some(ptr) = self.carve_here(len, align) {
                return Some(ptr);
            }
            self.reserve(len.checked_add(align)?)?;
            self.carve_here(len, align)
        }

        fn carve_here(&mut self, len: usize, align: usize) -> Option<*mut u8> {
            if self.base.is_null() {
                return None;
            }
            let start = self
                .used
                .checked_add(pad_to(self.base.addr().wrapping_add(self.used), align))?;
            let end = start.checked_add(len)?;
            if end > self.len {
                return None;
            }
            self.commit_to(end)?;
            self.used = end;
            // SAFETY: `start` is within the reservation.
            Some(unsafe { self.base.add(start) })
        }

        /// Commits the reservation up to `end` bytes, and a step ahead.
        fn commit_to(&mut self, end: usize) -> Option<()> {
            if end <= self.committed {
                return Some(());
            }
            let target = round_up(end, COMMIT_STEP)?.min(self.len);
            // SAFETY: `[committed, target)` lies within the reservation,
            // and nothing uses it yet. `committed` is a multiple of
            // `COMMIT_STEP` or the reservation's end, so of the page size.
            unsafe {
                mem::commit(
                    self.base.add(self.committed),
                    target - self.committed,
                    Protection::READ_WRITE,
                )
                .ok()?;
            }
            self.committed = target;
            Some(())
        }

        /// Makes a new reservation of at least `need` bytes the current one.
        /// What is left of the old one stays unused.
        fn reserve(&mut self, need: usize) -> Option<()> {
            let index = RESERVED_COUNT.load(Ordering::Relaxed);
            if index >= MAX_RESERVATIONS {
                return None;
            }
            let largest = RESERVE_SIZES.first().copied().unwrap_or(COMMIT_STEP);
            let (base, len) = if need > largest {
                let len = round_up(need, COMMIT_STEP)?;
                (mem::reserve(len).ok()?, len)
            } else {
                RESERVE_SIZES
                    .iter()
                    .filter(|&&len| len >= need)
                    .find_map(|&len| mem::reserve(len).ok().map(|base| (base, len)))?
            };
            let (start, end) = RESERVED.get(index)?;
            start.store(base.addr(), Ordering::Relaxed);
            end.store(base.addr().wrapping_add(len), Ordering::Relaxed);
            RESERVED_COUNT.store(index + 1, Ordering::Release);
            *self = Arena {
                base,
                used: 0,
                committed: 0,
                len,
            };
            Some(())
        }

        /// Grows the block at `ptr` of `old` bytes to `new` bytes, if it is
        /// the last one carved and the reservation has room.
        fn grow(&mut self, ptr: *mut u8, old: usize, new: usize) -> bool {
            if self.base.is_null() {
                return false;
            }
            let top = self.base.addr().wrapping_add(self.used);
            // A block of an older reservation can end where this one
            // starts; it must not grow into it.
            if ptr.addr() < self.base.addr() || ptr.addr().checked_add(old) != Some(top) {
                return false;
            }
            let Some(end) = self.used.checked_add(new - old) else {
                return false;
            };
            if end > self.len || self.commit_to(end).is_none() {
                return false;
            }
            self.used = end;
            true
        }
    }

    // ---- Small blocks ----------------------------------------------------

    /// A shard of small blocks.
    struct Shard {
        /// Where the next fresh block is carved.
        bump: *mut u8,
        /// Bytes left after `bump` in the current chunk.
        left: usize,
        /// Free blocks of each class, linked through their first word.
        free: [*mut u8; SMALL_CLASSES],
    }

    /// One shard, on a cache line of its own.
    #[repr(align(128))]
    struct Padded(Locked<Shard>);

    static SHARD: [Padded; SHARDS] = [const {
        Padded(Locked::new(Shard {
            bump: ptr::null_mut(),
            left: 0,
            free: [ptr::null_mut(); SMALL_CLASSES],
        }))
    }; SHARDS];

    /// The shard this thread starts from: a hash of its stack address, in
    /// steps of 1 MiB, which stays the same for a thread as long as its
    /// stack does not move across a boundary, and differs between threads.
    fn home_shard() -> usize {
        let probe = 0u8;
        let page = (ptr::from_ref(&probe).addr() >> 20) as u64;
        (page.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize
    }

    /// Runs `f` on a shard: this thread's, or the next free one.
    fn with_shard<R>(f: impl FnOnce(&mut Shard) -> R) -> R {
        let home = home_shard();
        let shard = (0..4)
            .map(|step| &SHARD[(home + step) % SHARDS].0)
            .find(|shard| shard.lock.try_lock())
            .unwrap_or_else(|| {
                let Padded(shard) = &SHARD[home % SHARDS];
                shard.lock.lock();
                shard
            });
        // SAFETY: the lock is held, so this is the only reference.
        let result = f(unsafe { &mut *shard.data.get() });
        shard.lock.unlock();
        result
    }

    impl Shard {
        /// A block of `class`, and whether it is fresh (reads as zero).
        fn alloc(&mut self, class: usize) -> Option<(*mut u8, bool)> {
            let head = *self.free.get(class)?;
            if !head.is_null() {
                // SAFETY: a free block of ours, whose first word links to
                // the next free block of the class.
                let next = unsafe { head.cast::<*mut u8>().read() };
                *self.free.get_mut(class)? = next;
                return Some((head, false));
            }
            let size = class_size(class)?;
            let align = class_align(class);
            let mut pad = pad_to(self.bump.addr(), align);
            if self.bump.is_null() || self.left < pad.checked_add(size)? {
                self.bump = ARENA.with(|arena| arena.carve(CHUNK, SMALL_ALIGN_MAX))?;
                self.left = CHUNK;
                pad = 0;
            }
            // SAFETY: `pad + size` bytes are left in the chunk.
            let block = unsafe { self.bump.add(pad) };
            // SAFETY: as above.
            self.bump = unsafe { block.add(size) };
            self.left -= pad + size;
            Some((block, true))
        }

        fn free(&mut self, block: *mut u8, class: usize) {
            let Some(head) = self.free.get_mut(class) else {
                return;
            };
            // SAFETY: `block` is a free block of the class, at least 16
            // bytes and aligned to 16: its first word is ours to use.
            unsafe { block.cast::<*mut u8>().write(*head) };
            *head = block;
        }
    }

    // ---- Large blocks ----------------------------------------------------

    /// Free large blocks of each class, linked through their first word;
    /// the second word is 1 if the pages after the first are decommitted.
    struct Large {
        free: [*mut u8; CLASSES],
    }

    static LARGE: Locked<Large> = Locked::new(Large {
        free: [ptr::null_mut(); CLASSES],
    });

    /// Bytes of free large blocks that are committed.
    static RETAINED: AtomicUsize = AtomicUsize::new(0);

    fn alloc_large(class: usize, align: usize, zero: bool, size: usize) -> Option<*mut u8> {
        let len = class_size(class)?;
        let page = mem::page_size();
        let align = align.max(page);
        let reused = LARGE.with(|large| {
            let head = *large.free.get(class)?;
            if head.is_null() || !head.addr().is_multiple_of(align) {
                return None;
            }
            // SAFETY: a free large block: its first two words are ours.
            let (next, decommitted) = unsafe {
                (
                    head.cast::<*mut u8>().read(),
                    head.cast::<usize>().add(1).read() != 0,
                )
            };
            *large.free.get_mut(class)? = next;
            Some((head, decommitted))
        });
        if let Some((block, decommitted)) = reused {
            let mut clear = size;
            if decommitted {
                // SAFETY: the block lies in a reservation of ours, and its
                // pages after the first are decommitted, unused.
                let committed = unsafe {
                    mem::commit(block.add(page), len - page, Protection::READ_WRITE).is_ok()
                };
                if !committed {
                    LARGE.with(|large| push_large(large, block, class, true));
                    return None;
                }
                clear = size.min(page);
            } else {
                RETAINED.fetch_sub(len, Ordering::Relaxed);
            }
            if zero {
                // SAFETY: the block is ours, `len >= size` bytes.
                unsafe { block.write_bytes(0, clear) };
            }
            return Some(block);
        }
        ARENA.with(|arena| arena.carve(len, align))
    }

    fn push_large(large: &mut Large, block: *mut u8, class: usize, decommitted: bool) {
        let Some(head) = large.free.get_mut(class) else {
            return;
        };
        // SAFETY: a free large block, at least a page: its first two words
        // are ours to use, and the first page is committed.
        unsafe {
            block.cast::<*mut u8>().write(*head);
            block.cast::<usize>().add(1).write(usize::from(decommitted));
        }
        *head = block;
    }

    /// Frees a large block; `keep` false decommits its pages but the first.
    pub(super) fn free_large(block: *mut u8, class: usize, keep: bool) {
        let Some(len) = class_size(class) else {
            return;
        };
        let page = mem::page_size();
        let mut decommitted = false;
        if !keep && len > page {
            // SAFETY: the block lies in a reservation of ours, and nothing
            // uses it any more.
            decommitted = unsafe { mem::decommit(block.add(page), len - page).is_ok() };
        }
        if !decommitted {
            RETAINED.fetch_add(len, Ordering::Relaxed);
        }
        LARGE.with(|large| push_large(large, block, class, decommitted));
    }

    // ---- Entry points ----------------------------------------------------

    /// A block for `layout`, zero-filled if `zero`; `None` if the system
    /// refuses memory.
    pub(super) fn alloc(layout: Layout, zero: bool) -> Option<*mut u8> {
        let class = class_for(layout);
        if class >= SMALL_CLASSES {
            return alloc_large(class, layout.align(), zero, layout.size());
        }
        let (block, fresh) = with_shard(|shard| shard.alloc(class))?;
        if zero && !fresh {
            // SAFETY: the block is ours and holds the class size, at least
            // `layout.size()` bytes.
            unsafe { block.write_bytes(0, layout.size()) };
        }
        Some(block)
    }

    /// Frees a block.
    ///
    /// # Safety
    ///
    /// `ptr` is a live block of this allocator, allocated with `layout`.
    pub(super) unsafe fn dealloc(ptr: *mut u8, layout: Layout) {
        let class = class_for(layout);
        if class >= SMALL_CLASSES {
            let len = class_size(class).unwrap_or(usize::MAX);
            let keep = RETAINED.load(Ordering::Relaxed).saturating_add(len) <= RETAIN;
            free_large(ptr, class, keep);
        } else {
            with_shard(|shard| shard.free(ptr, class));
        }
    }

    /// Whether the block at `ptr`, allocated with `old`, can serve `new`
    /// (same alignment) where it is: its class holds it, or it is the last
    /// block of the arena, which then grows.
    ///
    /// # Safety
    ///
    /// `ptr` is a live block of this allocator, allocated with `old`.
    pub(super) unsafe fn resize_in_place(ptr: *mut u8, old: Layout, new: Layout) -> bool {
        let old_class = class_for(old);
        let new_class = class_for(new);
        if old_class == new_class {
            return true;
        }
        if old_class < SMALL_CLASSES || new_class < old_class {
            return false;
        }
        let (Some(old_len), Some(new_len)) = (class_size(old_class), class_size(new_class)) else {
            return false;
        };
        ARENA.with(|arena| arena.grow(ptr, old_len, new_len))
    }
}

/// Where `oscall` cannot reserve memory: everything goes to `System`.
#[cfg(not(any(
    target_os = "linux",
    target_os = "fullrust",
    target_os = "macos",
    windows
)))]
mod pool {
    use std::alloc::Layout;

    pub(super) fn owns(_ptr: *mut u8) -> bool {
        false
    }

    pub(super) fn alloc(_layout: Layout, _zero: bool) -> Option<*mut u8> {
        None
    }

    pub(super) unsafe fn dealloc(_ptr: *mut u8, _layout: Layout) {}

    pub(super) unsafe fn resize_in_place(_ptr: *mut u8, _old: Layout, _new: Layout) -> bool {
        false
    }
}

#[cfg(test)]
#[cfg(any(
    target_os = "linux",
    target_os = "fullrust",
    target_os = "macos",
    windows
))]
mod tests {
    use std::alloc::{GlobalAlloc, Layout, System};

    use super::{Allocator, pool};

    /// A deterministic pseudo-random sequence (xorshift).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> usize {
            (self.next() % n) as usize
        }
    }

    /// Fills a block with a pattern derived from `seed`.
    fn fill(ptr: *mut u8, len: usize, seed: u8) {
        for i in 0..len {
            // SAFETY: the block holds `len` bytes.
            unsafe { ptr.add(i).write(seed.wrapping_add(i as u8)) };
        }
    }

    fn check(ptr: *const u8, len: usize, seed: u8) {
        for i in 0..len {
            // SAFETY: the block holds `len` bytes.
            let byte = unsafe { ptr.add(i).read() };
            assert_eq!(byte, seed.wrapping_add(i as u8), "byte {i} of {len}");
        }
    }

    #[test]
    fn classes() {
        let mut previous = 0;
        for class in 0..60 {
            let size = pool::class_size(class).unwrap();
            assert!(size > previous);
            assert_eq!(pool::class_of(size), class, "size {size}");
            assert_eq!(pool::class_of(previous + 1), class, "size {}", previous + 1);
            previous = size;
        }
        assert_eq!(pool::class_size(51), Some(256 << 10));
        let last = pool::class_of(isize::MAX as usize);
        assert!(pool::class_size(last).is_some());
        assert!(pool::class_size(last + 1).is_none());
        assert_eq!(pool::class_of(0), 0);
    }

    #[test]
    fn sizes_and_alignments() {
        let mut live = Vec::new();
        for shift in 0..=20 {
            for size in [
                0usize, 1, 7, 16, 17, 100, 129, 4095, 4096, 5000, 70_000, 300_000,
            ] {
                let align = 1usize << shift;
                let layout = Layout::from_size_align(size, align).unwrap();
                for zeroed in [false, true] {
                    // SAFETY: a valid layout; the block is freed below.
                    let ptr = unsafe {
                        if zeroed {
                            Allocator.alloc_zeroed(layout)
                        } else {
                            Allocator.alloc(layout)
                        }
                    };
                    assert!(!ptr.is_null());
                    assert!(ptr.addr().is_multiple_of(align), "{size} aligned {align}");
                    if zeroed {
                        // SAFETY: the block holds `size` bytes.
                        let bytes = unsafe { std::slice::from_raw_parts(ptr, size) };
                        assert!(bytes.iter().all(|&b| b == 0));
                    }
                    fill(ptr, size, shift as u8);
                    live.push((ptr, layout, shift as u8));
                }
            }
        }
        for &(ptr, layout, seed) in &live {
            check(ptr, layout.size(), seed);
        }
        for (ptr, layout, _) in live {
            // SAFETY: allocated above with this layout.
            unsafe { Allocator.dealloc(ptr, layout) };
        }
    }

    #[test]
    fn reused_blocks_are_zeroed_on_request() {
        for size in [24usize, 3000, 200_000, 1 << 20, 5 << 20] {
            let layout = Layout::from_size_align(size, 8).unwrap();
            // SAFETY: valid layouts; each block is freed once.
            unsafe {
                let ptr = Allocator.alloc(layout);
                fill(ptr, size, 0x5a);
                Allocator.dealloc(ptr, layout);
                let ptr = Allocator.alloc_zeroed(layout);
                let bytes = std::slice::from_raw_parts(ptr, size);
                assert!(bytes.iter().all(|&b| b == 0), "size {size}");
                Allocator.dealloc(ptr, layout);
            }
        }
    }

    #[test]
    fn realloc_keeps_contents() {
        let mut rng = Rng(0x1234_5678);
        for align in [1usize, 8, 64, 4096, 1 << 16] {
            let mut layout = Layout::from_size_align(1, align).unwrap();
            // SAFETY: a valid layout.
            let mut ptr = unsafe { Allocator.alloc(layout) };
            fill(ptr, 1, 3);
            for _ in 0..40 {
                let new_size = 1 + rng.below(3 << 20);
                // SAFETY: `ptr` is live with `layout`; `new_size` is small.
                let new = unsafe { Allocator.realloc(ptr, layout, new_size) };
                assert!(!new.is_null());
                assert!(new.addr().is_multiple_of(align));
                check(new, layout.size().min(new_size), 3);
                fill(new, new_size, 3);
                ptr = new;
                layout = Layout::from_size_align(new_size, align).unwrap();
            }
            // SAFETY: live with `layout`.
            unsafe { Allocator.dealloc(ptr, layout) };
        }
    }

    #[test]
    fn decommitted_large_blocks_come_back() {
        let layout = Layout::from_size_align(3 << 20, 8).unwrap();
        let class = pool::class_for(layout);
        // SAFETY: a valid layout; the block is freed once, then reused.
        unsafe {
            let ptr = Allocator.alloc(layout);
            fill(ptr, layout.size(), 9);
            pool::free_large(ptr, class, false);
            let again = Allocator.alloc_zeroed(layout);
            let bytes = std::slice::from_raw_parts(again, layout.size());
            assert!(bytes.iter().all(|&b| b == 0));
            fill(again, layout.size(), 1);
            Allocator.dealloc(again, layout);
        }
    }

    #[test]
    fn system_blocks_go_back_to_the_system() {
        let layout = Layout::from_size_align(100, 8).unwrap();
        // SAFETY: a block of `System`'s, freed and reallocated through
        // `Allocator`, which must hand it back to `System`.
        unsafe {
            let ptr = System.alloc(layout);
            assert!(!pool::owns(ptr));
            let ptr = Allocator.realloc(ptr, layout, 200);
            fill(ptr, 200, 4);
            Allocator.dealloc(ptr, Layout::from_size_align(200, 8).unwrap());
        }
    }

    #[test]
    fn threads() {
        let threads: Vec<_> = (0..8u64)
            .map(|seed| {
                std::thread::spawn(move || {
                    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9) | 1);
                    let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
                    for round in 0..20_000u32 {
                        if live.len() > 200 || (!live.is_empty() && rng.below(3) == 0) {
                            let (ptr, layout, tag) = live.swap_remove(rng.below(live.len() as u64));
                            check(ptr, layout.size().min(64), tag);
                            // SAFETY: allocated below with this layout.
                            unsafe { Allocator.dealloc(ptr, layout) };
                            continue;
                        }
                        let size = match rng.below(100) {
                            0 => rng.below(2 << 20),
                            1..10 => rng.below(64 << 10),
                            _ => rng.below(512),
                        };
                        let align = 1usize << rng.below(13);
                        let layout = Layout::from_size_align(size, align).unwrap();
                        // SAFETY: a valid layout.
                        let ptr = unsafe { Allocator.alloc(layout) };
                        assert!(!ptr.is_null() && ptr.addr().is_multiple_of(align));
                        let tag = round as u8;
                        fill(ptr, size.min(64), tag);
                        live.push((ptr, layout, tag));
                    }
                    // Hand the rest to another thread to free.
                    live.into_iter()
                        .map(|(ptr, layout, tag)| (ptr as usize, layout, tag))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let leftovers: Vec<_> = threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect();
        std::thread::spawn(move || {
            for (addr, layout, tag) in leftovers {
                let ptr = std::ptr::with_exposed_provenance_mut::<u8>(addr);
                check(ptr, layout.size().min(64), tag);
                // SAFETY: allocated by another thread with this layout.
                unsafe { Allocator.dealloc(ptr, layout) };
            }
        })
        .join()
        .unwrap();
    }
}
