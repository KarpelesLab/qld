//! Single-object GNU archives for tests on hosts whose ar only indexes Mach-O.

use std::path::Path;

/// Write a regular or thin archive, optionally indexing one externally
/// visible definition. A thin archive uses the GNU filename table even
/// when the member's name would fit in its header.
pub fn single(path: &Path, member: &str, thin: bool, symbol: Option<&str>) {
    fn header(out: &mut Vec<u8>, name: &str, size: usize) {
        use std::io::Write;
        assert!(name.len() <= 16);
        writeln!(
            out,
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`",
            0, 0, 0, 644
        )
        .unwrap();
    }
    let data = std::fs::read(path.parent().unwrap().join(member)).unwrap();
    let mut out = if thin { b"!<thin>\n" } else { b"!<arch>\n" }.to_vec();
    let offset = symbol.map(|symbol| {
        let size = (8 + symbol.len() + 1).next_multiple_of(2);
        header(&mut out, "/", size);
        out.extend(1u32.to_be_bytes());
        let offset = out.len();
        out.extend([0; 4]);
        out.extend(symbol.as_bytes());
        out.resize(offset + size - 4, 0);
        offset
    });
    if thin {
        let name = format!("{member}/\n");
        header(&mut out, "//", name.len().next_multiple_of(2));
        out.extend(name.as_bytes());
        out.resize(out.len().next_multiple_of(2), b'\n');
    }
    if let Some(offset) = offset {
        let start = u32::try_from(out.len()).unwrap();
        out[offset..offset + 4].copy_from_slice(&start.to_be_bytes());
    }
    if thin {
        header(&mut out, "/0", data.len());
    } else {
        header(&mut out, &format!("{member}/"), data.len());
        out.extend(data);
        out.resize(out.len().next_multiple_of(2), b'\n');
    }
    std::fs::write(path, out).unwrap();
}
