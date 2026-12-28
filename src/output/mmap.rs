//! The one `unsafe` operation of the writer: mapping the output file.
//!
//! Kept in its own module so the `unsafe_code` allowance covers nothing else.

#![allow(unsafe_code)]

use oscall::mem::{self, Mapping, Protection, Sharing};
use std::fs::File;
use std::io;

/// A writable, shared mapping of the output file.
pub(super) struct MmapMut(Mapping);

impl MmapMut {
    /// Writes the modified pages to storage (`msync`; on Windows the file's
    /// buffers too). `file` is the mapped file.
    pub(super) fn flush(&self, file: &File) -> io::Result<()> {
        Ok(mem::flush(self.0.as_ptr(), self.0.len(), file)?)
    }
}

impl std::ops::Deref for MmapMut {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        // SAFETY: readable memory of this length; see `map_output` for why
        // nothing else changes it.
        unsafe { self.0.as_slice() }
    }
}

impl std::ops::DerefMut for MmapMut {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: readable and writable memory of this length, borrowed
        // uniquely through `&mut self`; see `map_output`.
        unsafe { self.0.as_mut_slice() }
    }
}

/// Maps the first `len` bytes of `file` writable and shared.
///
/// `len` must be non-zero and the file must already be at least `len` bytes
/// long (the caller has just called `set_len`).
pub(super) fn map_output(file: &File, len: usize) -> io::Result<MmapMut> {
    // The mapped file must not be truncated or modified by anyone else
    // while the mapping is alive, otherwise accesses can fault (SIGBUS) or
    // observe torn data. The file was created by this process a moment ago
    // (a fresh temporary file, or a path we just unlinked and recreated)
    // and sized with `set_len`; no other process has a reason to hold it.
    // Another process deliberately truncating a linker's output while it is
    // being written is outside what we defend against, as for every
    // mmap-based linker (see docs/development.md). The mapping is only
    // exposed as `&mut [u8]` through the owning `OutputFile`, so Rust
    // aliasing rules hold within this process. That is what the `unsafe`
    // blocks of `MmapMut`'s `Deref` impls rely on.
    Ok(MmapMut(Mapping::file(
        file,
        0,
        len,
        Protection::READ_WRITE,
        Sharing::Shared,
    )?))
}
