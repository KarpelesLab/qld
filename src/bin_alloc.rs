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
//!   as it is used: a few dozen system calls for a whole link. When it is
//!   full, another reservation is made; the ranges of all of them are kept
//!   in a fixed table, which is how [`Allocator`] tells its blocks from the
//!   system allocator's.
//! - **Large blocks** (above 256 KiB) are whole pages of the arena. Freed,
//!   they become free ranges, kept by address and merged with their
//!   neighbours, that later blocks are cut from by best fit before fresh
//!   memory is used. A large block shrinks where it is, and grows where it
//!   is into a free range right after it, or into fresh memory if it is the
//!   last block carved, so a growing vector is rarely copied.
//! - **Small blocks** (up to 256 KiB) are sorted into 96 size classes:
//!   multiples of 16 bytes up to 128, then eight classes per power of two.
//!   Each of 64 shards has a free list per class and a 2 MiB piece of the
//!   arena (taken as a large block) to cut new blocks from. A thread uses
//!   the shard its stack address hashes to (no thread-local storage, which
//!   could allocate on some targets), or the next free one if that is
//!   busy, so threads rarely meet on a lock. A block of a class is aligned
//!   to the largest power of two dividing the class size (at most 4 KiB): a
//!   request with a larger alignment takes a larger class. A small block
//!   that grows within its class stays where it is.
//!
//! A block's class or length is computed from its `Layout` alone, so a
//! block needs no header. Nothing here depends on addresses in a way the
//! link could observe: the output does not change with the allocator.
//!
//! When the system refuses memory (no reservation can be made, the table
//! is full, a commit fails), the request goes to [`System`] instead, and
//! that block is freed there too. On targets `oscall` cannot reserve
//! memory on, everything goes to [`System`].
//!
//! # Off by default
//!
//! `QLD_ALLOC=qld` in the environment turns the allocator on for every
//! allocation made after `main` starts, `QLD_ALLOC=system` turns it off;
//! blocks keep going back to the allocator that made them, so either can
//! be chosen at any time. It is off by default (`ON_BY_DEFAULT`): on a
//! link of 3,000 objects it takes system time at 16 threads from 326 ms
//! (glibc with the old `mallopt` settings) or 612 ms (glibc's defaults)
//! down to 285, and wall time from 266 to 254 ms, with no fewer page
//! faults than glibc's defaults; but its peak RSS is 5 to 11 % higher than
//! glibc's, and on a link of a few large objects (qld itself) it is no
//! faster. Small blocks of one class cannot serve another, which glibc's
//! coalescing allows.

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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use oscall::mem::{self, Protection};

    /// Size classes up to 256 KiB, served from the shards.
    const SMALL_CLASSES: usize = 96;
    /// All the classes a `Layout` can need: eight per power of two up to
    /// `2^(BITS - 1)`.
    const CLASSES: usize = 8 + 8 * (usize::BITS as usize - 8);
    /// The largest alignment a small block is carved at.
    const SMALL_ALIGN_MAX: usize = 4096;
    /// What a shard takes from the arena at a time.
    const CHUNK: usize = 2 << 20;
    /// Shards of small blocks.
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
    const RESERVE_SIZES: [usize; 4] = [256 << 20, 64 << 20, 16 << 20, 4 << 20];
    /// Reservations [`owns`] knows about; when they are all used, new
    /// memory comes from the system allocator.
    const MAX_RESERVATIONS: usize = 64;

    /// The size class of a block of `size` bytes: `(size - 1) / 16` up to
    /// 128 bytes, then eight classes per power of two. Never more than
    /// `CLASSES - 1` for a size up to `2^(BITS - 1)`.
    pub(super) fn class_of(size: usize) -> usize {
        let size = size.max(1);
        if size <= 128 {
            return (size - 1) >> 4;
        }
        // `size - 1 >= 128`, so `k >= 7`, and `size` is in `(2^k, 2^(k+1)]`.
        let k = (usize::BITS - 1 - (size - 1).leading_zeros()) as usize;
        let base = 1usize << k;
        let step = base >> 3;
        let index = (size - base).div_ceil(step);
        8 + (k - 7) * 8 + index - 1
    }

    /// The size of the blocks of a class, or `None` past the last class.
    pub(super) fn class_size(class: usize) -> Option<usize> {
        if class < 8 {
            return Some(16 * (class + 1));
        }
        if class >= CLASSES {
            return None;
        }
        let k = 7 + (class - 8) / 8;
        let index = (class - 8) % 8 + 1;
        (1usize << k).checked_add(index << (k - 3))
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

    /// A free range of the arena: committed memory with stale contents.
    #[derive(Clone, Copy)]
    struct Range {
        start: *mut u8,
        len: usize,
    }

    const NO_RANGE: Range = Range {
        start: ptr::null_mut(),
        len: 0,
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
    }

    static ARENA: Locked<Arena> = Locked::new(Arena {
        base: ptr::null_mut(),
        used: 0,
        committed: 0,
        len: 0,
        free: [NO_RANGE; FREE_RANGES],
        count: 0,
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
            if let Some(block) = self.take_free(len, align) {
                return Some((block, true));
            }
            if let Some(block) = self.carve(len, align) {
                return Some((block, false));
            }
            self.reserve(len.checked_add(align)?)?;
            Some((self.carve(len, align)?, false))
        }

        /// The best-fitting free range for `len` bytes aligned to `align`.
        fn take_free(&mut self, len: usize, align: usize) -> Option<*mut u8> {
            let full = self.count >= FREE_RANGES;
            let mut best: Option<(usize, usize, usize)> = None;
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
                let waste = range.len - need;
                if best.is_none_or(|(_, _, least)| waste < least) {
                    best = Some((index, pad, waste));
                    if waste == 0 {
                        break;
                    }
                }
            }
            let (index, pad, rest) = best?;
            let range = *self.free.get(index)?;
            // SAFETY: `pad + len <= range.len`, within the range.
            let block = unsafe { range.start.add(pad) };
            // SAFETY: as above.
            let after = unsafe { block.add(len) };
            match (pad, rest) {
                (0, 0) => self.remove(index),
                (0, _) => self.set(index, after, rest),
                (_, 0) => self.set(index, range.start, pad),
                (_, _) => {
                    self.set(index, range.start, pad);
                    self.insert(index + 1, after, rest);
                }
            }
            Some(block)
        }

        fn set(&mut self, index: usize, start: *mut u8, len: usize) {
            if let Some(range) = self.free.get_mut(index) {
                *range = Range { start, len };
            }
        }

        fn remove(&mut self, index: usize) {
            if index < self.count {
                self.free.copy_within(index + 1..self.count, index);
                self.count -= 1;
            }
        }

        /// Inserts a range at `index`; drops it if the table is full (the
        /// memory is then not reused).
        fn insert(&mut self, index: usize, start: *mut u8, len: usize) {
            if self.count >= FREE_RANGES || index > self.count {
                return;
            }
            self.free.copy_within(index..self.count, index + 1);
            self.count += 1;
            self.set(index, start, len);
        }

        /// Returns `[start, start + len)` to the free ranges, merged with
        /// its neighbours in the same reservation.
        fn give(&mut self, start: *mut u8, len: usize) {
            let addr = start.addr();
            let Some(end) = addr.checked_add(len) else {
                return;
            };
            let free = self.free.get(..self.count).unwrap_or(&[]);
            let index = free.partition_point(|range| range.start.addr() < addr);
            let previous = index.checked_sub(1).and_then(|i| free.get(i).copied());
            let next = free.get(index).copied();
            let joins_previous = previous.is_some_and(|range| {
                range.start.addr().checked_add(range.len) == Some(addr)
                    && one_reservation(range.start.addr(), end)
            });
            let joins_next = next.is_some_and(|range| {
                range.start.addr() == end && one_reservation(addr, end.saturating_add(range.len))
            });
            match (previous, next) {
                (Some(previous), Some(next)) if joins_previous && joins_next => {
                    let len = previous.len.saturating_add(len).saturating_add(next.len);
                    self.set(index - 1, previous.start, len);
                    self.remove(index);
                }
                (Some(previous), _) if joins_previous => {
                    self.set(index - 1, previous.start, previous.len.saturating_add(len));
                }
                (_, Some(next)) if joins_next => {
                    self.set(index, start, len.saturating_add(next.len));
                }
                _ => self.insert(index, start, len),
            }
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
            let (start, end) = RESERVED.get(index)?;
            start.store(base.addr(), Ordering::Relaxed);
            end.store(base.addr().wrapping_add(len), Ordering::Relaxed);
            RESERVED_COUNT.store(index + 1, Ordering::Release);
            if !self.base.is_null() && self.committed > self.used {
                // SAFETY: `used <= committed <= len`: within the old one.
                let rest = unsafe { self.base.add(self.used) };
                self.give(rest, self.committed - self.used);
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
                if range.len == more {
                    self.remove(index);
                } else {
                    // SAFETY: `more < range.len`: within the range.
                    self.set(index, unsafe { range.start.add(more) }, range.len - more);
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

    // ---- Small blocks ----------------------------------------------------

    /// A shard of small blocks.
    struct Shard {
        /// Where the next block is carved.
        bump: *mut u8,
        /// Bytes left after `bump` in the current chunk.
        left: usize,
        /// Whether the current chunk may hold stale data.
        dirty: bool,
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
            dirty: false,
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
        /// A block of `class`, and whether it may hold stale data.
        fn alloc(&mut self, class: usize) -> Option<(*mut u8, bool)> {
            let head = *self.free.get(class)?;
            if !head.is_null() {
                // SAFETY: a free block of ours, whose first word links to
                // the next free block of the class.
                let next = unsafe { head.cast::<*mut u8>().read() };
                *self.free.get_mut(class)? = next;
                return Some((head, true));
            }
            let size = class_size(class)?;
            let align = class_align(class);
            let mut pad = pad_to(self.bump.addr(), align);
            if self.bump.is_null() || self.left < pad.checked_add(size)? {
                let (chunk, dirty) = ARENA.with(|arena| arena.take(CHUNK, SMALL_ALIGN_MAX))?;
                self.bump = chunk;
                self.left = CHUNK;
                self.dirty = dirty;
                pad = 0;
            }
            // SAFETY: `pad + size` bytes are left in the chunk.
            let block = unsafe { self.bump.add(pad) };
            // SAFETY: as above.
            self.bump = unsafe { block.add(size) };
            self.left -= pad + size;
            Some((block, self.dirty))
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

    // ---- Entry points ----------------------------------------------------

    /// The length of the large block for `layout`, whole pages.
    fn large_len(layout: Layout) -> Option<usize> {
        round_up(layout.size().max(1), mem::page_size())
    }

    /// A block for `layout`, zero-filled if `zero`; `None` if the system
    /// refuses memory.
    pub(super) fn alloc(layout: Layout, zero: bool) -> Option<*mut u8> {
        let class = class_for(layout);
        let (block, dirty) = if class < SMALL_CLASSES {
            with_shard(|shard| shard.alloc(class))?
        } else {
            let len = large_len(layout)?;
            let align = layout.align().max(mem::page_size());
            ARENA.with(|arena| arena.take(len, align))?
        };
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
        let class = class_for(layout);
        if class < SMALL_CLASSES {
            with_shard(|shard| shard.free(ptr, class));
        } else if let Some(len) = large_len(layout) {
            ARENA.with(|arena| arena.give(ptr, len));
        }
    }

    /// Whether the block at `ptr`, allocated with `old`, can serve `new`
    /// (same alignment) where it is: its class holds it, or, for a large
    /// block, it shrinks or the memory after it is free.
    ///
    /// # Safety
    ///
    /// `ptr` is a live block of this allocator, allocated with `old`.
    pub(super) unsafe fn resize_in_place(ptr: *mut u8, old: Layout, new: Layout) -> bool {
        let old_class = class_for(old);
        let new_class = class_for(new);
        if old_class < SMALL_CLASSES || new_class < SMALL_CLASSES {
            return old_class == new_class;
        }
        let (Some(old_len), Some(new_len)) = (large_len(old), large_len(new)) else {
            return false;
        };
        if new_len == old_len {
            return true;
        }
        if new_len < old_len {
            // SAFETY: `new_len < old_len`: within the block, whose tail
            // nobody uses any more.
            let tail = unsafe { ptr.add(new_len) };
            ARENA.with(|arena| arena.give(tail, old_len - new_len));
            return true;
        }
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
        let mut previous = 0;
        for class in 0..120 {
            let size = pool::class_size(class).unwrap();
            assert!(size > previous);
            assert_eq!(pool::class_of(size), class, "size {size}");
            assert_eq!(pool::class_of(previous + 1), class, "size {}", previous + 1);
            previous = size;
        }
        assert_eq!(pool::class_size(95), Some(256 << 10));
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
