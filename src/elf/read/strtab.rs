//! String tables (`SHT_STRTAB`).

/// A string table: NUL-terminated byte strings addressed by offset.
#[derive(Clone, Copy, Debug, Default)]
pub struct StringTable<'a> {
    data: &'a [u8],
    file_offset: u64,
}

impl<'a> StringTable<'a> {
    /// Wraps the contents of a string table found at `file_offset` in the
    /// file (the offset is only used for error messages).
    #[must_use]
    pub fn new(data: &'a [u8], file_offset: u64) -> Self {
        Self { data, file_offset }
    }

    /// The raw table contents.
    #[must_use]
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// File offset of the table.
    #[must_use]
    pub fn file_offset(&self) -> u64 {
        self.file_offset
    }

    /// Returns the string starting at `offset`, without its terminator.
    ///
    /// Returns `None` if `offset` is out of range or the string is not
    /// NUL-terminated within the table.
    #[inline]
    #[must_use]
    pub fn get(&self, offset: u32) -> Option<&'a [u8]> {
        let start = usize::try_from(offset).ok()?;
        let tail = self.data.get(start..)?;
        // -ffunction-sections and Rust codegen put long mangled names
        // in .shstrtab as well as in the symbol table.
        let len = find_long_nul(tail)?;
        tail.get(..len)
    }

    /// Return a symbol name and whether it contains an `@`. Finding the
    /// first NUL or `@` together avoids scanning unversioned names twice.
    #[inline]
    pub(super) fn symbol(&self, offset: u32) -> Option<(&'a [u8], bool)> {
        let tail = self.data.get(usize::try_from(offset).ok()?..)?;
        let end = find_terminator::<b'@'>(tail)?;
        if *tail.get(end)? == 0 {
            Some((tail.get(..end)?, false))
        } else {
            // An `@` does not guarantee a valid, terminated version.
            self.get(offset).map(|name| (name, true))
        }
    }
}

/// Finds the first NUL byte, a word at a time.
#[inline]
pub(crate) fn find_nul(bytes: &[u8]) -> Option<usize> {
    find_byte(bytes, 0)
}

/// Finds the first `needle` byte, a word at a time.
#[inline]
pub(crate) fn find_byte(bytes: &[u8], needle: u8) -> Option<usize> {
    find_masked(bytes, needle, 0)
}

/// Skip whole blocks of long strings using a reduction that LLVM can
/// vectorize. Clearing bit 6 matches both NUL and `@` (0x40) in symbol
/// names. For plain strings all eight bits matter.
#[inline]
fn find_terminator<const IGNORE: u8>(bytes: &[u8]) -> Option<usize> {
    let (blocks, _) = bytes.as_chunks::<32>();
    let mut base = 0usize;
    for block in blocks {
        if block.iter().fold(false, |hit, &b| hit | (b & !IGNORE == 0)) {
            break;
        }
        base = base.wrapping_add(32);
    }
    let end = find_masked(bytes.get(base..)?, 0, IGNORE)?;
    Some(base.wrapping_add(end))
}

/// Like `find_nul`, for tables that may contain many long strings.
#[inline]
pub(crate) fn find_long_nul(bytes: &[u8]) -> Option<usize> {
    find_terminator::<0>(bytes)
}

#[inline]
fn find_masked(bytes: &[u8], needle: u8, ignore: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    // XOR turns the needle into zero bytes (a no-op for NUL).
    let spread = LO.wrapping_mul(u64::from(needle));
    let mask = LO.wrapping_mul(u64::from(!ignore));
    let (words, _) = bytes.as_chunks::<8>();
    let mut base = 0usize;
    for word in words {
        let w = (u64::from_le_bytes(*word) ^ spread) & mask;
        let zero = w.wrapping_sub(LO) & !w & HI;
        if zero != 0 {
            // The lowest set bit marks the first zero byte (bytes after it
            // may be false positives, but they come later).
            let byte = (zero.trailing_zeros() / 8) as usize;
            return Some(base.wrapping_add(byte));
        }
        base = base.wrapping_add(8);
    }
    let rest = bytes.get(base..)?;
    rest.iter()
        .position(|&b| (b ^ needle) & !ignore == 0)
        .map(|i| base.wrapping_add(i))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn finds_nul_everywhere() {
        for len in 0..40 {
            for pos in 0..len {
                let mut v = vec![b'a'; len];
                v[pos] = 0;
                if pos + 1 < len {
                    v[len - 1] = 0;
                }
                assert_eq!(find_nul(&v), Some(pos), "len {len} pos {pos}");
            }
            assert_eq!(find_nul(&vec![0x80u8; len]), None);
        }
        // Bytes with the high bit set next to a zero must not confuse it.
        assert_eq!(find_nul(&[0x81, 0x80, 0x01, 0x00, 0xff, 0, 0, 0]), Some(3));
    }

    #[test]
    fn finds_any_byte_everywhere() {
        for needle in [b'@', 0x80, 0xff, 0x01] {
            for len in 0..40 {
                for pos in 0..len {
                    let mut v = vec![needle ^ 0x7e; len];
                    v[pos] = needle;
                    if pos + 1 < len {
                        v[len - 1] = needle;
                    }
                    assert_eq!(
                        find_byte(&v, needle),
                        Some(pos),
                        "{needle} len {len} pos {pos}"
                    );
                }
                assert_eq!(find_byte(&vec![needle ^ 1; len], needle), None);
            }
        }
        assert_eq!(find_byte(b"_ZN4llvm3foo@@VERS_1", b'@'), Some(12));
        assert_eq!(find_byte(&[0x3f, 0xc0, 0x41, 0x40, 0x40], b'@'), Some(3));
    }

    #[test]
    fn combined_terminator_and_version_search_matches_two_scans() {
        for len in 0..132 {
            for at in 0..=len {
                let mut data = vec![0xc0; len + 4];
                data[at] = b'@';
                data[len] = 0;
                data[len + 1] = b'@';
                let table = StringTable::new(&data, 0);
                for offset in [0, 1, 7, 15, 31, 32, len as u32, len as u32 + 1] {
                    let expected = table.get(offset).map(|name| (name, name.contains(&b'@')));
                    assert_eq!(table.symbol(offset), expected, "{len} {at} {offset}");
                }
                assert_eq!(find_long_nul(&data), Some(len));
            }
        }
    }

    #[test]
    fn long_table_offsets_and_unterminated_tails() {
        let mut data = vec![0xff; 512];
        for i in [0, 7, 24, 56, 89, 121, 250, 420] {
            data[i] = 0;
        }
        let table = StringTable::new(&data, 0);
        for start in 0..=data.len() {
            let tail = &data[start..];
            let expected = tail.iter().position(|&b| b == 0).map(|n| &tail[..n]);
            assert_eq!(table.get(start as u32), expected, "start {start}");
        }
    }

    #[test]
    fn lookups() {
        let table = StringTable::new(b"\0foo\0bar\0unterminated", 0);
        assert_eq!(table.get(0), Some(&b""[..]));
        assert_eq!(table.get(1), Some(&b"foo"[..]));
        assert_eq!(table.get(3), Some(&b"o"[..]));
        assert_eq!(table.get(5), Some(&b"bar"[..]));
        assert_eq!(table.get(9), None);
        assert_eq!(table.get(100), None);
        assert_eq!(table.get(u32::MAX), None);
    }
}
