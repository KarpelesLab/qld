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
//! Memory comes from the system through `oscall` alone, in large steps:
//!
//! - **Arena.** One large reservation of address space (64 GiB on 64-bit
//!   targets, smaller ones if that is refused), committed 64 MiB at a time
//!   as it is used: a few dozen system calls for a whole link. When it is
//!   full, another reservation is made; the ranges of all of them are kept
//!   in a fixed table, which is how [`Allocator`] tells its blocks from the
//!   system allocator's.
//! - **Large blocks** (above 256 KiB) are whole pages of the arena. Freed,
//!   they become free ranges, kept by address and merged with their
//!   neighbours, that later blocks are cut from by best fit, in memory that
//!   was used before if there is any. A large block shrinks where it is, and
//!   grows where it is into a free range right after it, or into fresh
//!   memory if it is the last block carved, so a growing vector is rarely
//!   copied. Free ranges keep a few megabytes of memory; beyond that, what
//!   was freed first goes back to the system.
//! - **Medium blocks** (above 1 KiB) are multiples of 64 bytes, cut from
//!   4 MiB segments. A free run of them is merged with the free runs next
//!   to it, and found again by length. A medium block shrinks and grows
//!   where it is, as a large one.
//! - **Small blocks** come in 64 size classes, the multiples of 16 bytes,
//!   from slabs: 64 KiB of blocks of one class. A slab whose blocks are all
//!   free goes back to a pool, for any class to use.
//!
//! Medium segments and slabs belong to one of 64 shards, and a thread
//! allocates from the shard that a small table gives for its stack address
//! (no thread-local storage, which could allocate on some targets), or from
//! the next free one if that is busy, so threads rarely meet on a lock. A
//! block goes back to the shard it came from: at once if that can be locked,
//! else through a lock-free list that the shard empties when it needs
//! memory.
//!
//! How a block is served is computed from its `Layout` alone, so a block
//! needs no header. Nothing here depends on addresses in a way the link
//! could observe: the output does not change with the allocator.
//!
//! When the system refuses memory (no reservation can be made, the table
//! is full, a commit fails), the request goes to [`System`] instead, and
//! that block is freed there too. On targets `oscall` cannot reserve
//! memory on, everything goes to [`System`].
//!
//! # Off by default
//!
//! The binary allocates from the system allocator unless `QLD_ALLOC=qld`
//! is in the environment (`QLD_ALLOC=system` is the default, spelled out).
//! The condition for turning it on is a peak RSS at or below glibc's at 1,
//! 8 and 16 threads. It holds with 8 and 16 threads; on one thread the
//! peak is within 0.3% of glibc's, but above it on a debug link. The
//! numbers are in `tests/projects/bench.md`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering};

/// The binary's global allocator: see the [module documentation](self).
pub struct Allocator;

/// Whether the allocator is on when `QLD_ALLOC` does not say.
const ON_BY_DEFAULT: bool = false;

/// Whether new blocks come from `pool`: set by [`configure`].
static ON: AtomicBool = AtomicBool::new(ON_BY_DEFAULT);

/// Reads `QLD_ALLOC` from the environment: `qld` turns the allocator on,
/// `system` off, for every allocation made from then on. Called once,
/// first thing in `main`.
pub fn configure() {
    match std::env::var_os("QLD_ALLOC") {
        Some(value) if value == "qld" => ON.store(true, Ordering::Relaxed),
        Some(value) if value == "system" => ON.store(false, Ordering::Relaxed),
        _ => {}
    }
}

/// `GlobalAlloc::alloc` and `alloc_zeroed`, from `pool` if `on`.
///
/// # Safety
///
/// As `GlobalAlloc::alloc`.
unsafe fn alloc(layout: Layout, zero: bool, on: bool) -> *mut u8 {
    if on && let Some(ptr) = pool::alloc(layout, zero) {
        return ptr;
    }
    // SAFETY: the caller's contract, passed on.
    unsafe {
        if zero {
            System.alloc_zeroed(layout)
        } else {
            System.alloc(layout)
        }
    }
}

/// `GlobalAlloc::dealloc`, to whichever allocator made the block.
///
/// # Safety
///
/// As `GlobalAlloc::dealloc`.
unsafe fn dealloc(ptr: *mut u8, layout: Layout) {
    if pool::owns(ptr) {
        // SAFETY: the caller's contract: `ptr` is a live block of ours,
        // allocated with `layout`.
        unsafe { pool::dealloc(ptr, layout) }
    } else {
        // SAFETY: not ours, so `System` allocated it, with `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// `GlobalAlloc::realloc`: a block stays with the allocator that made
/// it, unless it moves and `on` says otherwise.
///
/// # Safety
///
/// As `GlobalAlloc::realloc`.
unsafe fn realloc(ptr: *mut u8, layout: Layout, new_size: usize, on: bool) -> *mut u8 {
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
    let new = unsafe { alloc(new_layout, false, on) };
    if !new.is_null() {
        // SAFETY: both blocks hold at least the smaller size, and a fresh
        // block does not overlap a live one. The old block is ours and was
        // allocated with `layout`.
        unsafe {
            std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
            pool::dealloc(ptr, layout);
        }
    }
    new
}

// SAFETY: every block returned is either one `pool` hands out (at least
// `layout.size()` bytes aligned to `layout.align()`, used by nobody else
// until freed) or one `System` returns. `pool::owns` tells them apart by
// address alone, so each is freed and reallocated by the allocator that
// made it, whatever `ON` says by then.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        unsafe { alloc(layout, false, ON.load(Ordering::Relaxed)) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        unsafe { alloc(layout, true, ON.load(Ordering::Relaxed)) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract, passed on.
        unsafe { dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        unsafe { realloc(ptr, layout, new_size, ON.load(Ordering::Relaxed)) }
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
    use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

    use oscall::mem::{self, Protection};

    /// The largest small block: small blocks are served from slabs.
    pub(super) const SMALL_MAX: usize = 1024;
    /// Small size classes: multiples of 16 bytes.
    const SMALL_CLASSES: usize = SMALL_MAX / 16;
    /// The largest medium block: medium blocks are served from the shards'
    /// heaps. Anything larger is large.
    pub(super) const MEDIUM_MAX: usize = 256 << 10;
    /// Medium blocks are multiples of this, and aligned to it.
    const GRANULE: usize = 64;
    /// The size and alignment of segments, which slabs and medium heaps are
    /// made of.
    const SEGMENT: usize = 4 << 20;
    /// The size of a slab. The first one's worth of a slab segment holds
    /// its descriptors.
    const SLAB: usize = 64 << 10;
    const SLABS: usize = SEGMENT / SLAB;
    /// Shards of small and medium blocks.
    const SHARDS: usize = 64;
    /// Free ranges of the arena the allocator keeps track of; a range
    /// freed when they are all taken is not reused.
    const FREE_RANGES: usize = 4096;
    /// How far ahead of use the arena commits.
    #[cfg(target_pointer_width = "64")]
    const COMMIT_STEP: usize = 64 << 20;
    #[cfg(not(target_pointer_width = "64"))]
    const COMMIT_STEP: usize = 8 << 20;
    /// Reservation sizes tried in turn, largest first.
    #[cfg(target_pointer_width = "64")]
    const RESERVE_SIZES: [usize; 6] = [64 << 30, 16 << 30, 4 << 30, 1 << 30, 256 << 20, 64 << 20];
    #[cfg(not(target_pointer_width = "64"))]
    const RESERVE_SIZES: [usize; 4] = [256 << 20, 64 << 20, 16 << 20, 8 << 20];
    /// Reservations [`owns`] knows about; when they are all used, new
    /// memory comes from the system allocator.
    const MAX_RESERVATIONS: usize = 64;

    /// How a `Layout` is served. It depends on nothing else, so a block is
    /// freed the way it was allocated.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Class {
        /// From a slab of blocks of `16 * (class + 1)` bytes.
        Small(usize),
        /// This many granules of a shard's heap.
        Medium(usize),
        /// Whole pages of the arena, this many bytes.
        Large(usize),
        /// Not at all: the size overflows.
        TooLarge,
    }

    /// How `layout` is served.
    pub(super) fn class_of(layout: Layout) -> Class {
        let (size, align) = (layout.size(), layout.align());
        if align <= SMALL_MAX {
            // Slabs are aligned to their size, so a block whose size is a
            // multiple of a power of two is aligned to it.
            let size = size.max(1).next_multiple_of(align.max(16));
            if size <= SMALL_MAX {
                return Class::Small(size / 16 - 1);
            }
        }
        if size <= MEDIUM_MAX && align <= SLAB {
            return Class::Medium(size.max(1).div_ceil(GRANULE));
        }
        round_up(size.max(1), mem::page_size()).map_or(Class::TooLarge, Class::Large)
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

        /// Tries for a short while.
        fn lock_briefly(&self) -> bool {
            for _ in 0..64 {
                if self.try_lock() {
                    return true;
                }
                std::hint::spin_loop();
            }
            false
        }

        fn lock(&self) {
            while !self.lock_briefly() {
                std::thread::yield_now();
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

    // SAFETY: `data` is only reached with the lock held; what it holds
    // (pointers to memory of this process) may move between threads.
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
            // SAFETY: the lock was just taken.
            unsafe { self.with_locked(f) }
        }

        /// Runs `f` on the data and releases the lock.
        ///
        /// # Safety
        ///
        /// The caller has just taken the lock.
        unsafe fn with_locked<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            // SAFETY: the lock is held, so this is the only reference.
            let result = f(unsafe { &mut *self.data.get() });
            self.lock.unlock();
            result
        }
    }

    // ---- The arena -------------------------------------------------------

    /// A free range of the arena: committed memory.
    #[derive(Clone, Copy)]
    struct Range {
        start: *mut u8,
        len: usize,
        /// How much of it was written, so takes memory: an estimate.
        used: usize,
        /// Whether all of it reads as zero.
        clean: bool,
        /// When the last of it was freed.
        freed: u64,
        /// The shard of the thread that freed the last of it, whose caches
        /// may hold it.
        by: usize,
    }

    impl Range {
        /// Makes `self` as large as both.
        fn join(&mut self, other: Range) {
            self.len = self.len.saturating_add(other.len);
            self.used = self.used.saturating_add(other.used);
            self.clean &= other.clean;
            if other.freed > self.freed {
                self.freed = other.freed;
                self.by = other.by;
            }
        }
    }

    const NO_RANGE: Range = Range {
        start: ptr::null_mut(),
        len: 0,
        used: 0,
        clean: true,
        freed: 0,
        by: 0,
    };

    /// The reservations blocks are carved from, and the large blocks freed.
    struct Arena {
        /// The current reservation.
        base: *mut u8,
        /// Bytes carved from it so far.
        used: usize,
        /// Bytes of it committed so far.
        committed: usize,
        /// Bytes reserved.
        len: usize,
        /// Free ranges, by address; two are never adjacent in one
        /// reservation. The first `count` are set.
        free: [Range; FREE_RANGES],
        count: usize,
        /// The sum of `used` over the free ranges.
        kept: usize,
        /// How many ranges were freed.
        clock: u64,
    }

    static ARENA: Locked<Arena> = Locked::new(Arena {
        base: ptr::null_mut(),
        used: 0,
        committed: 0,
        len: 0,
        free: [NO_RANGE; FREE_RANGES],
        count: 0,
        kept: 0,
        clock: 0,
    });

    /// The address ranges of every reservation made, `[start, end)`; the
    /// first `RESERVED_COUNT` entries are set.
    static RESERVED: [(AtomicUsize, AtomicUsize); MAX_RESERVATIONS] =
        [const { (AtomicUsize::new(0), AtomicUsize::new(0)) }; MAX_RESERVATIONS];
    static RESERVED_COUNT: AtomicUsize = AtomicUsize::new(0);

    /// The reservation `addr` lies in.
    fn reservation(addr: usize) -> Option<usize> {
        let count = RESERVED_COUNT.load(Ordering::Acquire).min(MAX_RESERVATIONS);
        RESERVED.iter().take(count).position(|(start, end)| {
            (start.load(Ordering::Relaxed)..end.load(Ordering::Relaxed)).contains(&addr)
        })
    }

    /// Whether `ptr` lies in a reservation of this allocator.
    pub(super) fn owns(ptr: *mut u8) -> bool {
        reservation(ptr.addr()).is_some()
    }

    /// Whether `[a, b)`, `b > a`, lies in one reservation.
    fn one_reservation(a: usize, b: usize) -> bool {
        reservation(a).is_some() && reservation(a) == reservation(b.wrapping_sub(1))
    }

    /// Keeps Linux from backing the arena with huge pages where it does so
    /// unasked: finding them took more time than they save, and a segment
    /// used in part would take 2 MiB at a time.
    fn no_huge_pages(start: *mut u8, len: usize) {
        #[cfg(any(target_os = "linux", target_os = "fullrust"))]
        if len >= 2 << 20 {
            // A refusal changes nothing.
            let _ = mem::linux::huge_pages(start, len, false);
        }
        #[cfg(not(any(target_os = "linux", target_os = "fullrust")))]
        let _ = (start, len);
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
        /// `len` bytes aligned to `align` (a power of two), and whether
        /// they may hold stale data: a free range if one fits, else fresh
        /// memory, which reads as zero.
        fn take(&mut self, len: usize, align: usize) -> Option<(*mut u8, bool)> {
            if let Some((block, clean)) = self.take_free(len, align) {
                return Some((block, !clean));
            }
            if let Some(block) = self.carve(len, align) {
                return Some((block, false));
            }
            self.reserve(len.checked_add(align)?)?;
            Some((self.carve(len, align)?, false))
        }

        /// The best-fitting free range for `len` bytes aligned to `align`,
        /// and whether it reads as zero: one that takes memory already if
        /// there is one, and then one this thread freed, unless it is far
        /// too large.
        fn take_free(&mut self, len: usize, align: usize) -> Option<(*mut u8, bool)> {
            let full = self.count >= FREE_RANGES;
            let home = home_shard();
            let mut best: Option<(usize, usize, (bool, bool, usize))> = None;
            for (index, range) in self.free.iter().take(self.count).enumerate() {
                let pad = pad_to(range.start.addr(), align);
                let Some(need) = pad.checked_add(len) else {
                    continue;
                };
                // Padding before and a remainder after would take a new
                // entry.
                if need > range.len || (full && pad != 0 && need != range.len) {
                    continue;
                }
                let rest = range.len - need;
                let far = range.by != home || rest > len;
                let waste = (range.used < len, far, rest);
                if best.is_none_or(|(_, _, least)| waste < least) {
                    best = Some((index, pad, waste));
                    if waste == (false, false, 0) {
                        break;
                    }
                }
            }
            let (index, pad, (_, _, rest)) = best?;
            let range = *self.free.get(index)?;
            // SAFETY: `pad + len <= range.len`, within the range.
            let block = unsafe { range.start.add(pad) };
            // SAFETY: as above.
            let after = unsafe { block.add(len) };
            self.remove(index);
            // The used part is taken to be the block first, then the end.
            let used = range.used.saturating_sub(len);
            if rest != 0 {
                self.insert(
                    index,
                    Range {
                        start: after,
                        len: rest,
                        used: used.min(rest),
                        ..range
                    },
                );
            }
            if pad != 0 {
                self.insert(
                    index,
                    Range {
                        len: pad,
                        used: used.saturating_sub(rest).min(pad),
                        ..range
                    },
                );
            }
            Some((block, range.clean))
        }

        fn remove(&mut self, index: usize) {
            if index < self.count {
                let used = self.free.get(index).map_or(0, |range| range.used);
                self.kept = self.kept.saturating_sub(used);
                self.free.copy_within(index + 1..self.count, index);
                self.count -= 1;
            }
        }

        /// Inserts a range at `index`; drops it if the table is full (the
        /// memory is then not reused).
        fn insert(&mut self, index: usize, range: Range) {
            if self.count >= FREE_RANGES || index > self.count {
                return;
            }
            self.free.copy_within(index..self.count, index + 1);
            self.count += 1;
            if let Some(slot) = self.free.get_mut(index) {
                *slot = range;
                self.kept = self.kept.saturating_add(range.used);
            }
        }

        /// Returns `[start, start + len)` to the free ranges, merged with
        /// its neighbours in the same reservation. `clean` if it reads as
        /// zero and was not written.
        fn give(&mut self, start: *mut u8, len: usize, clean: bool) {
            let Some(end) = start.addr().checked_add(len) else {
                return;
            };
            self.clock = self.clock.wrapping_add(1);
            let mut whole = Range {
                start,
                len,
                used: if clean { 0 } else { len },
                clean,
                freed: self.clock,
                by: home_shard(),
            };
            let free = self.free.get(..self.count).unwrap_or(&[]);
            let mut index = free.partition_point(|range| range.start.addr() < start.addr());
            if let Some(next) = free.get(index).copied()
                && next.start.addr() == end
                && one_reservation(start.addr(), end.saturating_add(next.len))
            {
                whole.join(next);
                self.remove(index);
            }
            if let Some(before) = index.checked_sub(1)
                && let Some(previous) = self.free.get(before).copied()
                && previous.start.addr().checked_add(previous.len) == Some(start.addr())
                && one_reservation(previous.start.addr(), end)
            {
                whole.join(previous);
                whole.start = previous.start;
                self.remove(before);
                index = before;
            }
            self.insert(index, whole);
        }

        /// If the free ranges take more than `keep` bytes of memory, takes
        /// out the one freed first of those that take any.
        fn oldest(&mut self, keep: usize) -> Option<Range> {
            if self.kept <= keep {
                return None;
            }
            let free = self.free.get(..self.count)?;
            let (index, range) = free
                .iter()
                .enumerate()
                .filter(|(_, range)| range.used != 0)
                .min_by_key(|(_, range)| range.freed)?;
            let range = *range;
            self.remove(index);
            Some(range)
        }

        /// Carves `len` fresh bytes aligned to `align` from the current
        /// reservation.
        fn carve(&mut self, len: usize, align: usize) -> Option<*mut u8> {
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
            let pad = start - self.used;
            if pad != 0 {
                // SAFETY: `used` is within the reservation.
                self.give(unsafe { self.base.add(self.used) }, pad, true);
            }
            self.used = end;
            // SAFETY: `start` is within the reservation.
            Some(unsafe { self.base.add(start) })
        }

        /// Commits the reservation up to `end` bytes and a step ahead.
        fn commit_to(&mut self, end: usize) -> Option<()> {
            if end <= self.committed {
                return Some(());
            }
            let target = round_up(end, COMMIT_STEP)?.min(self.len);
            // SAFETY: `[committed, target)` lies within the reservation,
            // and nothing uses it yet. `committed` is a multiple of
            // `COMMIT_STEP`, so of the page size.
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
        /// What is committed and unused of the old one becomes a free range.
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
            no_huge_pages(base, len);
            let (start, end) = RESERVED.get(index)?;
            start.store(base.addr(), Ordering::Relaxed);
            end.store(base.addr().wrapping_add(len), Ordering::Relaxed);
            RESERVED_COUNT.store(index + 1, Ordering::Release);
            if !self.base.is_null() && self.committed > self.used {
                // SAFETY: `used <= committed <= len`: within the old one.
                let rest = unsafe { self.base.add(self.used) };
                self.give(rest, self.committed - self.used, true);
            }
            self.base = base;
            self.used = 0;
            self.committed = 0;
            self.len = len;
            Some(())
        }

        /// Grows the block at `ptr` from `old` to `new` bytes where it is:
        /// into the free range right after it, or into fresh memory if it
        /// is the last block carved.
        fn grow(&mut self, ptr: *mut u8, old: usize, new: usize) -> bool {
            let (Some(end), Some(more)) = (ptr.addr().checked_add(old), new.checked_sub(old))
            else {
                return false;
            };
            let free = self.free.get(..self.count).unwrap_or(&[]);
            let index = free.partition_point(|range| range.start.addr() < end);
            if let Some(range) = free.get(index).copied()
                && range.start.addr() == end
                && range.len >= more
                && one_reservation(ptr.addr(), end.saturating_add(more))
            {
                self.remove(index);
                if range.len != more {
                    let len = range.len - more;
                    let rest = Range {
                        // SAFETY: `more < range.len`: within the range.
                        start: unsafe { range.start.add(more) },
                        len,
                        used: range.used.saturating_sub(more).min(len),
                        ..range
                    };
                    self.insert(index, rest);
                }
                return true;
            }
            if self.base.is_null()
                || ptr.addr() < self.base.addr()
                || end != self.base.addr().wrapping_add(self.used)
            {
                return false;
            }
            let Some(top) = self.used.checked_add(more) else {
                return false;
            };
            if top > self.len || self.commit_to(top).is_none() {
                return false;
            }
            self.used = top;
            true
        }
    }

    /// How much memory the free ranges may take before what was freed first
    /// goes back to the system: enough for each thread to find the buffer
    /// it just freed again.
    fn keep() -> usize {
        let threads = THREAD_COUNT.load(Ordering::Relaxed);
        (2 + threads).min(16) << 20
    }

    /// Frees whole pages of the arena. What was freed last is kept for the
    /// next block of its size; beyond [`keep`], what was freed first goes
    /// back to the system.
    ///
    /// # Safety
    ///
    /// They are (the end of) a live large block.
    unsafe fn free_large(start: *mut u8, len: usize) {
        let keep = keep();
        if len > keep {
            // SAFETY: the caller's contract.
            unsafe { give_back(start, len) };
            return;
        }
        let mut old = ARENA.with(|arena| {
            arena.give(start, len, false);
            arena.oldest(keep)
        });
        while let Some(range) = old {
            // SAFETY: the range was taken out of the free ranges, so it is
            // this thread's.
            unsafe { give_back(range.start, range.len) };
            old = ARENA.with(|arena| arena.oldest(keep));
        }
    }

    /// Gives the memory of whole pages of the arena back to the system, and
    /// the pages to the free ranges.
    ///
    /// # Safety
    ///
    /// They are the caller's, and nobody uses what is in them.
    unsafe fn give_back(start: *mut u8, len: usize) {
        // SAFETY: the caller's contract.
        if unsafe { renew(start, len) } {
            ARENA.with(|arena| arena.give(start, len, true));
        }
        // On failure, what the range is now is not known: it is not used
        // again.
    }

    /// Replaces committed pages with fresh ones, which take no memory until
    /// they are written and read as zero.
    ///
    /// # Safety
    ///
    /// The pages are the caller's, and nobody uses what is in them.
    #[cfg(not(windows))]
    unsafe fn renew(start: *mut u8, len: usize) -> bool {
        use oscall::mem::unix::MapOptionsExt;
        // SAFETY: the caller's contract; the pages are whole, in a
        // reservation of ours.
        unsafe {
            mem::MapOptions::new()
                .protection(Protection::READ_WRITE)
                .replace_at(start)
                .map_anonymous(len)
                .is_ok_and(|start| {
                    no_huge_pages(start, len);
                    true
                })
        }
    }

    /// As above.
    ///
    /// # Safety
    ///
    /// As above.
    #[cfg(windows)]
    unsafe fn renew(start: *mut u8, len: usize) -> bool {
        // SAFETY: the caller's contract; the pages are whole, in a
        // reservation of ours.
        unsafe {
            mem::decommit(start, len).is_ok()
                && mem::commit(start, len, Protection::READ_WRITE).is_ok()
        }
    }

    // ---- Slabs: small blocks ----------------------------------------------

    /// One slab: 64 KiB of blocks of one size class. All but `owner` belongs
    /// to the owning shard and is only touched with its lock held.
    struct Slab {
        /// The shard the slab belongs to. Set before a block of the slab is
        /// handed out, and constant while one is live.
        owner: AtomicUsize,
        class: usize,
        /// The first byte of the slab.
        start: *mut u8,
        /// Free blocks, linked through their first word.
        free: *mut Node,
        /// Bytes from `start` that were ever handed out.
        carved: usize,
        /// Live blocks.
        used: usize,
        /// Whether the part not yet carved may hold stale data.
        dirty: bool,
        /// Neighbours in the shard's list of slabs of the class that have
        /// free blocks.
        next: *mut Slab,
        previous: *mut Slab,
    }

    /// The start of a slab segment. The descriptors are of `SLABS` slabs;
    /// the first is not used, since its slab is this header.
    struct SlabSegment {
        slabs: [Slab; SLABS],
        /// Slabs not in use, one bit each, and those of them never used.
        free: u64,
        fresh: u64,
        /// Whether the segment was made of memory used before.
        dirty: bool,
        /// Neighbours in the pool's list of segments with free slabs.
        next: *mut SlabSegment,
        previous: *mut SlabSegment,
    }

    const _: () = assert!(size_of::<SlabSegment>() <= SLAB && SLABS == 64);

    /// The bits of the slabs of a segment that hold blocks.
    const ALL_SLABS: u64 = !1;

    /// The slab segments with free slabs.
    struct SlabPool {
        first: *mut SlabSegment,
    }

    static SLAB_POOL: Locked<SlabPool> = Locked::new(SlabPool {
        first: ptr::null_mut(),
    });

    /// The start of the segment `ptr` lies in.
    fn segment_of(ptr: *mut u8) -> *mut u8 {
        ptr.map_addr(|addr| addr & !(SEGMENT - 1))
    }

    /// The descriptor of the slab `block`, a small block, lies in.
    fn slab_of(block: *mut u8) -> *mut Slab {
        let segment = segment_of(block).cast::<SlabSegment>();
        let index = (block.addr() % SEGMENT) / SLAB;
        // SAFETY: a small block lies in a slab segment, which starts with a
        // `SlabSegment`; `index` is below `SLABS`.
        unsafe { (&raw mut (*segment).slabs).cast::<Slab>().add(index) }
    }

    impl SlabPool {
        /// A slab of `class` for shard `owner`, with no block handed out.
        fn take(&mut self, class: usize, owner: usize) -> Option<*mut Slab> {
            if self.first.is_null() {
                let (start, dirty) = ARENA.with(|arena| arena.take(SEGMENT, SEGMENT))?;
                let segment = start.cast::<SlabSegment>();
                // SAFETY: the segment is ours, large enough and aligned; the
                // descriptors need no value until their slab is taken.
                unsafe {
                    (&raw mut (*segment).free).write(ALL_SLABS);
                    (&raw mut (*segment).fresh).write(ALL_SLABS);
                    (&raw mut (*segment).dirty).write(dirty);
                    (&raw mut (*segment).next).write(ptr::null_mut());
                    (&raw mut (*segment).previous).write(ptr::null_mut());
                }
                self.first = segment;
            }
            let segment = self.first;
            // SAFETY: segments in the list are initialized, have a free
            // slab, and are only reached with the pool's lock, which is
            // held. The descriptor of a free slab is nobody else's.
            unsafe {
                // One used before if there is one: its pages are there.
                let used = (*segment).free & !(*segment).fresh;
                let from = if used != 0 { used } else { (*segment).free };
                let index = from.trailing_zeros() as usize % SLABS;
                let bit = 1u64 << index;
                let dirty = (*segment).dirty || (*segment).fresh & bit == 0;
                (*segment).free &= !bit;
                (*segment).fresh &= !bit;
                if (*segment).free == 0 {
                    self.unlink(segment);
                }
                let slab = (&raw mut (*segment).slabs).cast::<Slab>().add(index);
                slab.write(Slab {
                    owner: AtomicUsize::new(owner),
                    class,
                    start: segment.cast::<u8>().add(index * SLAB),
                    free: ptr::null_mut(),
                    carved: 0,
                    used: 0,
                    dirty,
                    next: ptr::null_mut(),
                    previous: ptr::null_mut(),
                });
                Some(slab)
            }
        }

        /// Takes back a slab without live blocks, for any class; a segment
        /// left without any goes back to the arena if another has room.
        fn give(&mut self, slab: *mut Slab) {
            // SAFETY: the slab's segment is initialized, and only reached
            // with the pool's lock, which is held.
            unsafe {
                let start = (*slab).start;
                let segment = segment_of(start).cast::<SlabSegment>();
                let index = (start.addr() % SEGMENT) / SLAB;
                if (*segment).free == 0 {
                    (*segment).next = self.first;
                    (*segment).previous = ptr::null_mut();
                    if !self.first.is_null() {
                        (*self.first).previous = segment;
                    }
                    self.first = segment;
                }
                (*segment).free |= 1u64 << index;
                let alone = self.first == segment && (*segment).next.is_null();
                if (*segment).free == ALL_SLABS && !alone {
                    self.unlink(segment);
                    ARENA.with(|arena| arena.give(segment.cast(), SEGMENT, false));
                }
            }
        }

        /// Takes a segment out of the list.
        ///
        /// # Safety
        ///
        /// The segment is in the list.
        unsafe fn unlink(&mut self, segment: *mut SlabSegment) {
            // SAFETY: the segment and its neighbours are initialized.
            unsafe {
                let (next, previous) = ((*segment).next, (*segment).previous);
                if previous.is_null() {
                    self.first = next;
                } else {
                    (*previous).next = next;
                }
                if !next.is_null() {
                    (*next).previous = previous;
                }
            }
        }
    }

    // ---- Heaps: medium blocks ----------------------------------------------

    /// Granules of a segment.
    const GRANULES: usize = SEGMENT / GRANULE;

    /// The start of a heap segment: 4 MiB of medium blocks and free runs.
    /// All but `owner` belongs to the owning shard.
    struct HeapSegment {
        /// The shard the segment belongs to, constant.
        owner: usize,
        /// Whether the segment was made of memory used before.
        dirty: bool,
        /// The first granule never handed out; the rest is free, and in no
        /// bin while the segment is the shard's current one.
        top: usize,
        /// Granules handed out and not freed.
        live: usize,
        /// For the first and the last granule of every free run, a set bit.
        /// The bits of all others are clear.
        ends: Ends,
    }

    /// The first granule after the header.
    const HEAP_START: usize = size_of::<HeapSegment>().div_ceil(GRANULE);

    /// What the first bytes of a free run hold. Its last word holds its
    /// length too.
    struct Run {
        next: *mut Run,
        previous: *mut Run,
        /// Granules.
        len: usize,
    }

    const _: () = assert!(size_of::<Run>() + size_of::<usize>() <= GRANULE);

    /// Bins of free runs by length: one per granule up to 32, then 16 per
    /// power of two up to a whole segment.
    const BINS: usize = 32 + 16 * 12;

    /// The bin a run of `len` granules, `0 < len <= GRANULES`, is in.
    fn bin_of(len: usize) -> usize {
        if len < 32 {
            return len;
        }
        let k = (usize::BITS - 1 - len.leading_zeros()) as usize;
        (32 + (k - 5) * 16 + ((len >> (k - 4)) & 15)).min(BINS - 1)
    }

    /// The granule `ptr` starts in its segment.
    fn granule_of(ptr: *mut u8) -> usize {
        (ptr.addr() % SEGMENT) / GRANULE
    }

    /// A bit per granule of a segment.
    struct Ends([u64; GRANULES / 64]);

    impl Ends {
        fn get(&self, granule: usize) -> bool {
            self.0
                .get(granule / 64)
                .is_some_and(|word| word >> (granule % 64) & 1 != 0)
        }

        fn set(&mut self, granule: usize, on: bool) {
            if let Some(word) = self.0.get_mut(granule / 64) {
                let bit = 1u64 << (granule % 64);
                *word = if on { *word | bit } else { *word & !bit };
            }
        }
    }

    /// A shard's heap of medium blocks: segments cut into blocks and free
    /// runs of granules. Runs are merged with their neighbours when they are
    /// freed, and found by length through the bins.
    struct Heap {
        /// The segment whose untouched end new blocks are cut from.
        current: *mut HeapSegment,
        bins: [*mut Run; BINS],
        /// The bins that hold a run.
        filled: [u64; BINS.div_ceil(64)],
    }

    impl Heap {
        const fn new() -> Self {
            Self {
                current: ptr::null_mut(),
                bins: [ptr::null_mut(); BINS],
                filled: [0; BINS.div_ceil(64)],
            }
        }

        /// The granules of `segment` from `start`, `len` of them, become a
        /// free run.
        ///
        /// # Safety
        ///
        /// They lie in the segment, which is this heap's, nobody uses them,
        /// and the granules around them are not free.
        unsafe fn insert(&mut self, segment: *mut HeapSegment, start: usize, len: usize) {
            let bin = bin_of(len);
            // SAFETY: the run is ours to write, and holds a `Run` and a word
            // after it.
            unsafe {
                let bytes = segment.cast::<u8>().add(start * GRANULE);
                let run = bytes.cast::<Run>();
                let head = self.bins.get(bin).copied().unwrap_or(ptr::null_mut());
                run.write(Run {
                    next: head,
                    previous: ptr::null_mut(),
                    len,
                });
                bytes.add(len * GRANULE).cast::<usize>().sub(1).write(len);
                if !head.is_null() {
                    (*head).previous = run;
                }
                if let Some(slot) = self.bins.get_mut(bin) {
                    *slot = run;
                }
                if let Some(word) = self.filled.get_mut(bin / 64) {
                    *word |= 1 << (bin % 64);
                }
                (*segment).ends.set(start, true);
                (*segment).ends.set(start + len - 1, true);
            }
        }

        /// Takes a free run out of its bin; returns its length.
        ///
        /// # Safety
        ///
        /// `run` is a free run of this heap.
        unsafe fn remove(&mut self, run: *mut Run) -> usize {
            // SAFETY: a free run starts with a `Run`, and so do its
            // neighbours in the bin.
            unsafe {
                let Run {
                    next,
                    previous,
                    len,
                } = run.read();
                if !next.is_null() {
                    (*next).previous = previous;
                }
                if !previous.is_null() {
                    (*previous).next = next;
                } else {
                    let bin = bin_of(len);
                    if let Some(slot) = self.bins.get_mut(bin) {
                        *slot = next;
                    }
                    if next.is_null()
                        && let Some(word) = self.filled.get_mut(bin / 64)
                    {
                        *word &= !(1 << (bin % 64));
                    }
                }
                let segment = segment_of(run.cast()).cast::<HeapSegment>();
                let start = granule_of(run.cast());
                (*segment).ends.set(start, false);
                (*segment).ends.set(start + len - 1, false);
                len
            }
        }

        /// A free run of at least `len` granules.
        fn find(&self, len: usize) -> Option<*mut Run> {
            // Runs in the bin of `len` may be shorter: look at a few.
            let bin = bin_of(len);
            let mut run = *self.bins.get(bin)?;
            for _ in 0..8 {
                if run.is_null() {
                    break;
                }
                // SAFETY: runs in a bin are free runs of this heap.
                unsafe {
                    if (*run).len >= len {
                        return Some(run);
                    }
                    run = (*run).next;
                }
            }
            // Those in the bins after it are all longer.
            let from = bin + 1;
            let mut mask = !0u64 << (from % 64);
            for (index, word) in self.filled.iter().enumerate().skip(from / 64) {
                let set = word & mask;
                if set != 0 {
                    let bin = index * 64 + set.trailing_zeros() as usize;
                    return self.bins.get(bin).copied().filter(|run| !run.is_null());
                }
                mask = !0;
            }
            None
        }

        /// `len` granules aligned to `align` (a power of two), and whether
        /// they may hold stale data.
        fn alloc(&mut self, len: usize, align: usize, owner: usize) -> Option<(*mut u8, bool)> {
            let slack = (align / GRANULE).saturating_sub(1);
            if let Some(run) = self.find(len + slack) {
                let segment = segment_of(run.cast()).cast::<HeapSegment>();
                // SAFETY: `run` is a free run of this heap; its first
                // granules up to `pad`, the block and the rest are apart and
                // within it.
                unsafe {
                    let found = self.remove(run);
                    let start = granule_of(run.cast());
                    let pad = pad_to(run.addr(), align) / GRANULE;
                    if pad != 0 {
                        self.insert(segment, start, pad);
                    }
                    let rest = found - pad - len;
                    if rest != 0 {
                        self.insert(segment, start + pad + len, rest);
                    }
                    (*segment).live += len;
                    return Some((run.cast::<u8>().add(pad * GRANULE), true));
                }
            }
            let room = |segment: *mut HeapSegment| {
                // SAFETY: the current segment is initialized.
                !segment.is_null() && GRANULES - unsafe { (*segment).top } >= len + slack
            };
            if !room(self.current) {
                let (start, dirty) = ARENA.with(|arena| arena.take(SEGMENT, SEGMENT))?;
                self.retire();
                let segment = start.cast::<HeapSegment>();
                // SAFETY: the segment is ours, large enough and aligned.
                unsafe {
                    if dirty {
                        segment.write_bytes(0, 1);
                    }
                    // The rest of it is zero: no free run, nothing live.
                    (&raw mut (*segment).owner).write(owner);
                    (&raw mut (*segment).dirty).write(dirty);
                    (&raw mut (*segment).top).write(HEAP_START);
                }
                self.current = segment;
            }
            let segment = self.current;
            // SAFETY: the segment has `len + slack` granules from `top`.
            unsafe {
                let top = (*segment).top;
                let bytes = segment.cast::<u8>().add(top * GRANULE);
                let pad = pad_to(bytes.addr(), align) / GRANULE;
                (*segment).top = top + pad + len;
                (*segment).live += len;
                if pad != 0 {
                    self.free_run(segment, top, pad);
                }
                Some((bytes.add(pad * GRANULE), (*segment).dirty))
            }
        }

        /// Puts the untouched end of the current segment in a bin.
        fn retire(&mut self) {
            let segment = self.current;
            self.current = ptr::null_mut();
            if segment.is_null() {
                return;
            }
            // SAFETY: the segment is this heap's, and nobody uses what is
            // after `top`.
            unsafe {
                let top = (*segment).top;
                (*segment).top = GRANULES;
                if top < GRANULES {
                    self.free_run(segment, top, GRANULES - top);
                }
            }
        }

        /// Frees `len` granules at `block`.
        ///
        /// # Safety
        ///
        /// They are (the end of) a live block of this heap.
        unsafe fn free(&mut self, block: *mut u8, len: usize) {
            let segment = segment_of(block).cast::<HeapSegment>();
            // SAFETY: the caller's contract.
            unsafe {
                (*segment).live -= len;
                if (*segment).live == 0 && segment != self.current {
                    self.release(segment, granule_of(block), len);
                } else {
                    self.free_run(segment, granule_of(block), len);
                }
            }
        }

        /// Makes granules a free run, merged with the free runs around it.
        ///
        /// # Safety
        ///
        /// They lie in the segment, which is this heap's, and nobody uses
        /// them.
        unsafe fn free_run(&mut self, segment: *mut HeapSegment, start: usize, len: usize) {
            // SAFETY: a set bit next to the granules is the last granule of
            // the run before them, whose last word is its length, or the
            // first of the run after them.
            unsafe {
                let (start, len) = self.merge(segment, start, len);
                if segment == self.current && start + len == (*segment).top && (*segment).live == 0
                {
                    // Nothing is left in it: start over.
                    (*segment).dirty = true;
                    (*segment).top = start;
                    return;
                }
                self.insert(segment, start, len);
            }
        }

        /// Takes the free runs around granules out of their bins, and
        /// returns the whole.
        ///
        /// # Safety
        ///
        /// As [`free_run`](Self::free_run).
        unsafe fn merge(
            &mut self,
            segment: *mut HeapSegment,
            mut start: usize,
            mut len: usize,
        ) -> (usize, usize) {
            // SAFETY: as `free_run`.
            unsafe {
                let bytes = segment.cast::<u8>();
                if (*segment).ends.get(start + len) {
                    len += self.remove(bytes.add((start + len) * GRANULE).cast());
                }
                if (*segment).ends.get(start - 1) {
                    let before = bytes.add(start * GRANULE).cast::<usize>().sub(1).read();
                    start -= before;
                    len += self.remove(bytes.add(start * GRANULE).cast());
                }
            }
            (start, len)
        }

        /// Gives a segment with no live block back to the arena, once the
        /// block that was its last is merged with the runs around it.
        ///
        /// # Safety
        ///
        /// The segment is this heap's, is not the current one, and has no
        /// live block; `start` and `len` are the last one freed.
        unsafe fn release(&mut self, segment: *mut HeapSegment, start: usize, len: usize) {
            // SAFETY: the caller's contract. Nothing being live, the merged
            // run is all of the segment, so none of it is in a bin.
            unsafe { self.merge(segment, start, len) };
            ARENA.with(|arena| arena.give(segment.cast(), SEGMENT, false));
        }

        /// Grows a block from `old` to `new` granules where it is, into the
        /// free run after it or the end of the current segment.
        ///
        /// # Safety
        ///
        /// `block` is a live block of `old` granules of this heap.
        unsafe fn grow(&mut self, block: *mut u8, old: usize, new: usize) -> bool {
            let segment = segment_of(block).cast::<HeapSegment>();
            let end = granule_of(block) + old;
            let more = new - old;
            // SAFETY: the caller's contract; a set bit after the block is
            // the first granule of a free run.
            unsafe {
                if (*segment).ends.get(end) {
                    let run = segment.cast::<u8>().add(end * GRANULE).cast::<Run>();
                    if (*run).len < more {
                        return false;
                    }
                    let len = self.remove(run);
                    if len != more {
                        self.insert(segment, end + more, len - more);
                    }
                } else if segment == self.current && end == (*segment).top && GRANULES - end >= more
                {
                    (*segment).top += more;
                } else {
                    return false;
                }
                (*segment).live += more;
            }
            true
        }
    }

    // ---- Shards ------------------------------------------------------------

    /// What the first two words of a free small block, or of a block on its
    /// way to its shard, hold.
    struct Node {
        next: *mut Node,
        /// Granules of a medium block, 0 for a small one. Set in an inbox
        /// only.
        len: usize,
    }

    /// The small and medium blocks of (mostly) one thread.
    struct Shard {
        /// Slabs with free blocks, by class.
        slabs: [*mut Slab; SMALL_CLASSES],
        heap: Heap,
    }

    /// One shard, on cache lines of its own.
    #[repr(align(128))]
    struct Home {
        shard: Locked<Shard>,
        /// Blocks freed while the shard was locked, to be freed by whoever
        /// needs memory of it next.
        inbox: Inbox,
    }

    #[repr(align(128))]
    struct Inbox(AtomicPtr<Node>);

    static HOMES: [Home; SHARDS] = [const {
        Home {
            shard: Locked::new(Shard {
                slabs: [ptr::null_mut(); SMALL_CLASSES],
                heap: Heap::new(),
            }),
            inbox: Inbox(AtomicPtr::new(ptr::null_mut())),
        }
    }; SHARDS];

    /// Entries of [`THREADS`].
    const THREAD_SLOTS: usize = 256;
    /// Which shard the thread with its stack in a MiB of address space uses:
    /// the number of the MiB, shifted, and the shard, in a table hashed by
    /// the former. 0 for a free entry.
    static THREADS: [AtomicUsize; THREAD_SLOTS] = [const { AtomicUsize::new(0) }; THREAD_SLOTS];
    /// How many entries were made.
    static THREAD_COUNT: AtomicUsize = AtomicUsize::new(0);

    /// The shard this thread starts from. Threads are told apart by the MiB
    /// their stack pointer is in: no thread-local storage, which allocates
    /// on some targets. A thread whose stack crosses into another MiB has
    /// two shards, which is harmless.
    fn home_shard() -> usize {
        let probe = 0u8;
        let page = ptr::from_ref(&probe).addr() >> 20;
        let entry = |shard: usize| page << 8 | shard;
        let hash = ((page as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as usize;
        for step in 0..8 {
            let Some(slot) = THREADS.get((hash + step) % THREAD_SLOTS) else {
                break;
            };
            let mut found = slot.load(Ordering::Relaxed);
            if found == 0 {
                let shard = THREAD_COUNT.fetch_add(1, Ordering::Relaxed) % SHARDS;
                match slot.compare_exchange(0, entry(shard), Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => return shard,
                    Err(other) => found = other,
                }
            }
            if found >> 8 == page {
                return found % SHARDS;
            }
        }
        hash % SHARDS
    }

    /// Runs `f` on a shard, given its number: this thread's, or the next
    /// free one.
    fn with_shard<R>(f: impl FnOnce(&mut Shard, usize) -> R) -> R {
        let first = home_shard();
        for step in 0..4 {
            let index = (first + step) % SHARDS;
            let Home { shard, .. } = &HOMES[index];
            if shard.lock.lock_briefly() {
                // SAFETY: the lock was just taken.
                return unsafe { shard.with_locked(|shard| f(shard, index)) };
            }
        }
        HOMES[first % SHARDS]
            .shard
            .with(|shard| f(shard, first % SHARDS))
    }

    impl Shard {
        /// Frees the blocks in the shard's inbox.
        fn empty_inbox(&mut self, index: usize) {
            let Home { inbox, .. } = &HOMES[index % SHARDS];
            if inbox.0.load(Ordering::Relaxed).is_null() {
                return;
            }
            let mut node = inbox.0.swap(ptr::null_mut(), Ordering::Acquire);
            while !node.is_null() {
                // SAFETY: blocks in the inbox are blocks of this shard that
                // their owner gave up, starting with a `Node`.
                unsafe {
                    let Node { next, len } = node.read();
                    self.free(node.cast(), len);
                    node = next;
                }
            }
        }

        /// A small block of `class`, and whether it may hold stale data.
        fn alloc_small(&mut self, class: usize, index: usize) -> Option<(*mut u8, bool)> {
            if self.slabs.get(class)?.is_null() {
                self.empty_inbox(index);
            }
            let mut slab = *self.slabs.get(class)?;
            if slab.is_null() {
                slab = SLAB_POOL.with(|pool| pool.take(class, index))?;
                *self.slabs.get_mut(class)? = slab;
            }
            let size = 16 * (class + 1);
            // SAFETY: slabs in the list are this shard's, of this class, and
            // have a block that is free or not yet carved.
            unsafe {
                let block = (*slab).free;
                let result = if block.is_null() {
                    let block = (*slab).start.add((*slab).carved);
                    (*slab).carved += size;
                    (block, (*slab).dirty)
                } else {
                    (*slab).free = (*block).next;
                    (block.cast(), true)
                };
                (*slab).used += 1;
                if (*slab).free.is_null() && SLAB - (*slab).carved < size {
                    self.unlink(slab);
                }
                Some(result)
            }
        }

        /// Frees a block of `len` granules, or a small one if `len` is 0.
        ///
        /// # Safety
        ///
        /// `block` is such a block, of this shard, and nobody uses it.
        unsafe fn free(&mut self, block: *mut u8, len: usize) {
            if len != 0 {
                // SAFETY: the caller's contract.
                unsafe { self.heap.free(block, len) };
                return;
            }
            let slab = slab_of(block);
            // SAFETY: the slab of a small block is initialized and, being
            // this shard's, ours to change; the block is ours to write.
            unsafe {
                let size = 16 * ((*slab).class + 1);
                let full = (*slab).free.is_null() && SLAB - (*slab).carved < size;
                let node = block.cast::<Node>();
                (&raw mut (*node).next).write((*slab).free);
                (*slab).free = node;
                (*slab).used -= 1;
                if full {
                    let Some(head) = self.slabs.get_mut((*slab).class) else {
                        return;
                    };
                    (*slab).next = *head;
                    (*slab).previous = ptr::null_mut();
                    if !head.is_null() {
                        (**head).previous = slab;
                    }
                    *head = slab;
                }
                // An empty slab goes back for any class to use, unless it is
                // the last of its own.
                if (*slab).used == 0 && !((*slab).next.is_null() && (*slab).previous.is_null()) {
                    self.unlink(slab);
                    SLAB_POOL.with(|pool| pool.give(slab));
                }
            }
        }

        /// Takes a slab out of the list of its class.
        ///
        /// # Safety
        ///
        /// The slab is in the list.
        unsafe fn unlink(&mut self, slab: *mut Slab) {
            // SAFETY: the slab and its neighbours are this shard's.
            unsafe {
                let (next, previous) = ((*slab).next, (*slab).previous);
                if !previous.is_null() {
                    (*previous).next = next;
                } else if let Some(head) = self.slabs.get_mut((*slab).class) {
                    *head = next;
                }
                if !next.is_null() {
                    (*next).previous = previous;
                }
                (*slab).next = ptr::null_mut();
                (*slab).previous = ptr::null_mut();
            }
        }
    }

    /// Frees a small (`len` 0) or medium block: at once if its shard can be
    /// locked, else through the shard's inbox.
    ///
    /// # Safety
    ///
    /// `block` is a live block of `len` granules, or a small one.
    unsafe fn free_block(block: *mut u8, len: usize) {
        // SAFETY: the owner is set before a block is handed out and stays
        // while one is live; the caller got the block from the thread that
        // allocated it, so sees it.
        let owner = unsafe {
            if len == 0 {
                (*slab_of(block)).owner.load(Ordering::Relaxed)
            } else {
                (*segment_of(block).cast::<HeapSegment>()).owner
            }
        };
        let Home { shard, inbox } = &HOMES[owner % SHARDS];
        if shard.lock.try_lock() {
            // SAFETY: the lock was just taken, and the block is the shard's.
            unsafe { shard.with_locked(|shard| shard.free(block, len)) };
            return;
        }
        let node = block.cast::<Node>();
        let mut head = inbox.0.load(Ordering::Relaxed);
        loop {
            // SAFETY: the block is the caller's to give up, and holds a
            // `Node`; nobody sees it before the exchange.
            unsafe { node.write(Node { next: head, len }) };
            // `Release` pairs with the `Acquire` in `empty_inbox`. The whole
            // list is taken at once there, so a head seen twice is no
            // problem.
            match inbox
                .0
                .compare_exchange_weak(head, node, Ordering::Release, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(other) => head = other,
            }
        }
    }

    // ---- Entry points ----------------------------------------------------

    /// A block for `layout`, zero-filled if `zero`; `None` if the system
    /// refuses memory.
    pub(super) fn alloc(layout: Layout, zero: bool) -> Option<*mut u8> {
        let (block, dirty) = match class_of(layout) {
            Class::Small(class) => with_shard(|shard, index| shard.alloc_small(class, index)),
            Class::Medium(len) => with_shard(|shard, index| {
                shard.empty_inbox(index);
                shard.heap.alloc(len, layout.align(), index)
            }),
            Class::Large(len) => {
                let align = layout.align().max(mem::page_size());
                ARENA.with(|arena| arena.take(len, align))
            }
            Class::TooLarge => None,
        }?;
        if zero && dirty {
            // SAFETY: the block is ours and holds at least `layout.size()`
            // bytes.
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
        match class_of(layout) {
            // SAFETY: the caller's contract.
            Class::Small(_) => unsafe { free_block(ptr, 0) },
            // SAFETY: the caller's contract.
            Class::Medium(len) => unsafe { free_block(ptr, len) },
            // SAFETY: the caller's contract.
            Class::Large(len) => unsafe { free_large(ptr, len) },
            Class::TooLarge => {}
        }
    }

    /// Whether the block at `ptr`, allocated with `old`, can serve `new`
    /// (same alignment) where it is: it has the same class, or it is not
    /// small, stays medium or large, and shrinks or has free memory after
    /// it.
    ///
    /// # Safety
    ///
    /// `ptr` is a live block of this allocator, allocated with `old`.
    pub(super) unsafe fn resize_in_place(ptr: *mut u8, old: Layout, new: Layout) -> bool {
        match (class_of(old), class_of(new)) {
            (old, new) if old == new => old != Class::TooLarge,
            (Class::Medium(old), Class::Medium(new)) if new < old => {
                // SAFETY: the end of the block, which nobody uses any more.
                unsafe { free_block(ptr.add(new * GRANULE), old - new) };
                true
            }
            (Class::Medium(old), Class::Medium(new)) => {
                // SAFETY: medium blocks lie in heap segments.
                let owner = unsafe { (*segment_of(ptr).cast::<HeapSegment>()).owner };
                let Home { shard, .. } = &HOMES[owner % SHARDS];
                shard.lock.lock_briefly()
                    // SAFETY: the lock was just taken, and the block is the
                    // shard's, live, of `old` granules.
                    && unsafe { shard.with_locked(|shard| shard.heap.grow(ptr, old, new)) }
            }
            (Class::Large(old), Class::Large(new)) if new < old => {
                // SAFETY: `new < old`: within the block, whose tail nobody
                // uses any more.
                unsafe { free_large(ptr.add(new), old - new) };
                true
            }
            (Class::Large(old), Class::Large(new)) => ARENA.with(|arena| arena.grow(ptr, old, new)),
            _ => false,
        }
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

    use super::pool;

    /// The binary's allocator, always on.
    struct Allocator;

    // SAFETY: the binary's allocator, always on.
    unsafe impl GlobalAlloc for Allocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's contract, passed on.
            unsafe { super::alloc(layout, false, true) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's contract, passed on.
            unsafe { super::alloc(layout, true, true) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the caller's contract, passed on.
            unsafe { super::dealloc(ptr, layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: the caller's contract, passed on.
            unsafe { super::realloc(ptr, layout, new_size, true) }
        }
    }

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
        use pool::Class;
        let class = |size, align| pool::class_of(Layout::from_size_align(size, align).unwrap());
        assert_eq!(class(0, 1), Class::Small(0));
        assert_eq!(class(16, 8), Class::Small(0));
        assert_eq!(class(17, 1), Class::Small(1));
        assert_eq!(class(17, 64), Class::Small(3));
        assert_eq!(class(pool::SMALL_MAX, 1), Class::Small(63));
        assert_eq!(class(1, pool::SMALL_MAX), Class::Small(63));
        assert_eq!(class(pool::SMALL_MAX + 1, 1), Class::Medium(17));
        assert_eq!(class(1, 4096), Class::Medium(1));
        assert_eq!(class(pool::MEDIUM_MAX, 1), Class::Medium(4096));
        let pages = 3 * pool::MEDIUM_MAX;
        assert_eq!(class(pages, 1), Class::Large(pages));
        assert!(matches!(class(1, 1 << 20), Class::Large(_)));
        assert_eq!(
            class(isize::MAX as usize, 1),
            Class::Large(1 << (usize::BITS - 1))
        );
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

    /// Free ranges are split and merged with stale and fresh parts in them:
    /// whatever a zeroed block is cut from, it reads as zero.
    #[test]
    fn large_zeroed_blocks_from_mixed_ranges() {
        let mut rng = Rng(0x9e37_79b9);
        let mut live: Vec<(*mut u8, Layout)> = Vec::new();
        for _ in 0..800 {
            if live.len() > 12 || (!live.is_empty() && rng.below(2) == 0) {
                let (ptr, layout) = live.swap_remove(rng.below(live.len() as u64));
                // SAFETY: allocated below with this layout.
                unsafe { Allocator.dealloc(ptr, layout) };
                continue;
            }
            let size = pool::MEDIUM_MAX + 1 + rng.below(3 << 20);
            let align = 1usize << (3 + rng.below(18));
            let layout = Layout::from_size_align(size, align).unwrap();
            // SAFETY: a valid layout; the block holds `size` bytes, zeroed.
            unsafe {
                let ptr = Allocator.alloc_zeroed(layout);
                assert!(!ptr.is_null());
                let words = std::slice::from_raw_parts(ptr.cast::<u64>(), size / 8);
                assert!(words.iter().all(|&word| word == 0), "size {size}");
                ptr.write_bytes(0xa5, size);
                live.push((ptr, layout));
            }
        }
        for (ptr, layout) in live {
            // SAFETY: allocated above with this layout.
            unsafe { Allocator.dealloc(ptr, layout) };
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
    fn large_blocks_are_reused_split_and_grown() {
        let mb = |n: usize| Layout::from_size_align(n << 20, 8).unwrap();
        // SAFETY: valid layouts; every block is freed once.
        unsafe {
            // Two neighbours freed merge into one range, which a larger
            // block then fits in, and a block grows into the free range
            // after it without moving.
            let a = Allocator.alloc(mb(3));
            let b = Allocator.alloc(mb(3));
            let c = Allocator.alloc(mb(1));
            fill(c, 1 << 20, 7);
            Allocator.dealloc(a, mb(3));
            Allocator.dealloc(b, mb(3));
            let d = Allocator.alloc_zeroed(mb(5));
            let bytes = std::slice::from_raw_parts(d, 5 << 20);
            assert!(bytes.iter().all(|&b| b == 0));
            fill(d, 5 << 20, 2);
            let e = Allocator.realloc(d, mb(5), 6 << 20);
            check(e, 5 << 20, 2);
            fill(e, 6 << 20, 3);
            // Shrinking keeps the block where it is.
            let f = Allocator.realloc(e, mb(6), 2 << 20);
            assert_eq!(f, e);
            check(f, 2 << 20, 3);
            check(c, 1 << 20, 7);
            Allocator.dealloc(f, mb(2));
            Allocator.dealloc(c, mb(1));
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
