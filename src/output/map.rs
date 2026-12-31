//! Shared text layout and destinations for GNU-style link maps.

use std::fmt::{Display, Write as _};

use crate::args::LinkOptions;
use crate::error::{Error, Result};

/// Render only on demand. A standalone cross-reference table goes to
/// the caller's text sink, or is appended to the requested map.
pub(crate) fn write(
    options: &LinkOptions,
    cref: Option<&str>,
    render: impl FnOnce() -> String,
) -> Result<()> {
    if options.map_file.is_none() && !options.print_map {
        if let Some(cref) = cref {
            options.print_text(cref);
        }
        return Ok(());
    }
    let mut text = render();
    if let Some(cref) = cref {
        text.push_str(cref);
    }
    if let Some(path) = &options.map_file {
        std::fs::write(path, &text).map_err(|e| Error::io(path, e))?;
    }
    if options.print_map {
        options.print_text(&text);
    }
    Ok(())
}

/// A map in lld's column format. A relocatable file has no image base,
/// so each output section starts at offset zero.
pub(crate) struct Map(String);

impl Map {
    pub(crate) fn new() -> Self {
        Self(format!(
            "{:>16} {:>8} {:>5} Out     In      Symbol\n",
            "VMA", "Size", "Align"
        ))
    }

    pub(crate) fn section(&mut self, addr: u64, size: u64, align: u64, name: impl Display) {
        let _ = writeln!(self.0, "{addr:>16x} {size:>8x} {align:>5} {name}");
    }

    pub(crate) fn input(&mut self, addr: u64, size: u64, align: u64, name: impl Display) {
        let _ = writeln!(self.0, "{addr:>16x} {size:>8x} {align:>5}         {name}");
    }

    pub(crate) fn symbol(&mut self, value: u64, name: &[u8], local: bool) {
        let _ = writeln!(
            self.0,
            "{value:>16x} {:>8x} {:>5}                 {}{}",
            0,
            0,
            if local { "(local) " } else { "" },
            String::from_utf8_lossy(name)
        );
    }

    pub(crate) fn start_discarded(&mut self) {
        self.0.push_str("\nDiscarded input sections\n\n");
        let _ = writeln!(self.0, "{:>8} {:>5} In", "Size", "Align");
    }

    pub(crate) fn discarded(&mut self, size: u64, align: u64, name: impl Display) {
        let _ = writeln!(self.0, "{size:>8x} {align:>5} {name}");
    }

    pub(crate) fn finish(self) -> String {
        self.0
    }
}
