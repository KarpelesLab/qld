//! The `/<ECSYMBOLS>/` member of an archive: the index of the names its
//! ARM64EC and x86-64 members define.
//!
//! A library may hold native ARM64 members beside ARM64EC ones, so the
//! ordinary index of such an archive names only the native symbols. The
//! member is a little-endian count, that many 16-bit numbers, which are
//! 1-based indexes into the member offsets of the *second linker member*,
//! and as many NUL-terminated names, sorted.

#![deny(clippy::arithmetic_side_effects)]

use crate::error::{Error, Result};

use super::Source;

const MAGIC: &[u8] = b"!<arch>\n";
const HEADER_SIZE: usize = 60;

/// A name, and the offset of the header of the member that defines it.
pub type EcSymbol<'a> = (&'a [u8], u64);

/// The names in `archive`'s `/<ECSYMBOLS>/` member, each with the header
/// offset of the member that defines it. `None` when the archive has no
/// such member, or an empty one: its ordinary index then names everything.
///
/// # Errors
///
/// Returns [`Error::Malformed`] when the member is truncated, or names a
/// member the second linker member does not have.
pub fn ec_symbols<'a>(archive: &'a [u8], source: Source<'_>) -> Result<Option<Vec<EcSymbol<'a>>>> {
    let malformed = |at: usize, what: &'static str| {
        Error::malformed(source.path, u64::try_from(at).unwrap_or(u64::MAX), what)
    };
    // The special members come first: up to two `/` ones, then
    // `/<ECSYMBOLS>/` and `//` in either order.
    let mut linker_members: Vec<&'a [u8]> = Vec::new();
    let mut found = None;
    let mut at = MAGIC.len();
    while let Some(header) = archive
        .get(at..)
        .and_then(<[u8]>::first_chunk::<HEADER_SIZE>)
    {
        let name = header.get(..16).unwrap_or_default().trim_ascii_end();
        let size = header.get(48..58).unwrap_or_default().trim_ascii();
        let size = std::str::from_utf8(size)
            .ok()
            .and_then(|digits| digits.parse::<usize>().ok())
            .ok_or_else(|| malformed(at, "archive member size"))?;
        let start = at.saturating_add(HEADER_SIZE);
        let end = start
            .checked_add(size)
            .filter(|&end| end <= archive.len())
            .ok_or_else(|| malformed(at, "archive member size"))?;
        let data = archive.get(start..end).unwrap_or_default();
        match name {
            b"/" => linker_members.push(data),
            b"/<ECSYMBOLS>/" => found = Some((start, data)),
            b"//" => {}
            _ => break,
        }
        at = end.saturating_add(end & 1);
    }
    let Some((start, data)) = found else {
        return Ok(None);
    };
    let bad = || malformed(start, "archive ECSYMBOLS member");
    let word = |data: &[u8], at: usize| -> Option<u32> {
        data.get(at..)?
            .first_chunk::<4>()
            .map(|bytes| u32::from_le_bytes(*bytes))
    };
    let count = word(data, 0).ok_or_else(bad)? as usize;
    if count == 0 {
        return Ok(None);
    }
    let second = linker_members.get(1).copied().ok_or_else(bad)?;
    let members = word(second, 0).ok_or_else(bad)? as usize;
    let names_at = count
        .checked_mul(2)
        .and_then(|size| size.checked_add(4))
        .ok_or_else(bad)?;
    let (indexes, _) = data.get(4..names_at).ok_or_else(bad)?.as_chunks::<2>();
    let mut names = data.get(names_at..).unwrap_or_default();
    let mut out = Vec::with_capacity(count);
    for index in indexes {
        let index = usize::from(u16::from_le_bytes(*index));
        let end = names.iter().position(|&byte| byte == 0).ok_or_else(bad)?;
        let (name, rest) = names.split_at_checked(end).ok_or_else(bad)?;
        names = rest.get(1..).unwrap_or_default();
        if index == 0 || index > members {
            return Err(bad());
        }
        let offset = index
            .checked_mul(4)
            .and_then(|at| word(second, at))
            .ok_or_else(bad)?;
        out.push((name, u64::from(offset)));
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = format!("{name:<48}{:<10}`\n", data.len()).into_bytes();
        out.extend_from_slice(data);
        if out.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    fn archive(ec: &[u8]) -> Vec<u8> {
        let second = [1u32.to_le_bytes(), 0x1234u32.to_le_bytes()].concat();
        [
            MAGIC.to_vec(),
            member("/", &[0; 4]),
            member("/", &second),
            member("/<ECSYMBOLS>/", ec),
            member("a.o/", b"x"),
        ]
        .concat()
    }

    #[allow(clippy::type_complexity)]
    fn read(archive: &[u8]) -> Result<Option<Vec<(Vec<u8>, u64)>>> {
        let source = Source::new(std::path::Path::new("t.lib"));
        Ok(ec_symbols(archive, source)?
            .map(|list| list.into_iter().map(|(n, at)| (n.to_vec(), at)).collect()))
    }

    #[test]
    fn reads_names_through_the_second_linker_member() {
        let ec = [&2u32.to_le_bytes()[..], &[1, 0, 1, 0], b"#f\0f\0"].concat();
        assert_eq!(
            read(&archive(&ec)).unwrap(),
            Some(vec![(b"#f".to_vec(), 0x1234), (b"f".to_vec(), 0x1234)])
        );
        assert_eq!(read(&archive(&[0; 4])).unwrap(), None);
        assert_eq!(read(MAGIC).unwrap(), None);
    }

    #[test]
    fn malformed_members_are_errors() {
        for ec in [
            &b""[..],
            b"\x02\0\0\0\x01\0",
            b"\x01\0\0\0\x02\0f\0",
            b"\x01\0\0\0\0\0f\0",
            b"\x01\0\0\0\x01\0f",
            b"\xff\xff\xff\xff",
        ] {
            assert!(read(&archive(ec)).is_err(), "{ec:?}");
        }
    }
}
