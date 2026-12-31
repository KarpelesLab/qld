//! ARM64EC function names.
//!
//! The ARM64EC version of a function has a name of its own, so that it can
//! stand beside the x86-64 one: `#name` for a C function, and for a C++
//! function the x86-64 name with `$$h` after the qualified name
//! (`?f@@YAXXZ` is `?f@@$$hYAXXZ`). Finding that place needs a parser for
//! the Microsoft mangling, which this module has just enough of: it skips
//! names and types, and builds nothing.

#![deny(clippy::arithmetic_side_effects)]

/// The mark in the ARM64EC name of a C++ function.
const CXX_MARK: &[u8] = b"$$h";

/// How deeply names and types may nest in one another.
const MAX_DEPTH: u32 = 64;

/// The ARM64EC name of the function `name`, or `None` when it already is
/// one, or is a C++ name that cannot be parsed.
#[must_use]
pub fn mangle(name: &[u8]) -> Option<Vec<u8>> {
    match name.first()? {
        b'#' => None,
        b'?' => {
            if find_mark(name).is_some() {
                return None;
            }
            let mut skipper = Skipper {
                rest: name.get(1..)?,
                depth: 0,
            };
            skipper.qualified_symbol()?;
            let at = name.len().checked_sub(skipper.rest.len())?;
            let (head, tail) = name.split_at_checked(at)?;
            Some([head, CXX_MARK, tail].concat())
        }
        _ => Some([b"#".as_slice(), name].concat()),
    }
}

/// The plain name of the ARM64EC function `name`, or `None` when `name` is
/// not an ARM64EC name.
#[must_use]
pub fn demangle(name: &[u8]) -> Option<Vec<u8>> {
    if let Some(plain) = name.strip_prefix(b"#") {
        return (!plain.is_empty()).then(|| plain.to_vec());
    }
    if name.first() != Some(&b'?') {
        return None;
    }
    let at = find_mark(name)?;
    let head = name.get(..at)?;
    let tail = name.get(at.checked_add(CXX_MARK.len())?..)?;
    (!tail.is_empty()).then(|| [head, tail].concat())
}

/// `name`, or the plain name if it is an ARM64EC one.
#[must_use]
pub fn plain(name: &[u8]) -> Vec<u8> {
    demangle(name).unwrap_or_else(|| name.to_vec())
}

fn find_mark(name: &[u8]) -> Option<usize> {
    name.windows(CXX_MARK.len()).position(|w| w == CXX_MARK)
}

/// Skips over parts of a Microsoft C++ name. `None` means the name is not
/// one this grammar covers.
struct Skipper<'n> {
    rest: &'n [u8],
    depth: u32,
}

impl Skipper<'_> {
    fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    fn next(&mut self) -> Option<u8> {
        let (&first, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(first)
    }

    fn eat(&mut self, text: &[u8]) -> bool {
        match self.rest.strip_prefix(text) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    /// Runs `part` one level down.
    fn nested(&mut self, part: impl FnOnce(&mut Self) -> Option<()>) -> Option<()> {
        self.depth = self.depth.checked_add(1).filter(|&d| d <= MAX_DEPTH)?;
        part(self)?;
        self.depth = self.depth.saturating_sub(1);
        Some(())
    }

    /// Up to and including the next `@`.
    fn until_at(&mut self) -> Option<usize> {
        let at = self.rest.iter().position(|&byte| byte == b'@')?;
        self.rest = self.rest.get(at.checked_add(1)?..)?;
        Some(at)
    }

    /// A non-empty identifier and its `@`.
    fn simple(&mut self) -> Option<()> {
        (self.until_at()? > 0).then_some(())
    }

    /// A back reference to an earlier name or parameter.
    fn back_reference(&mut self) -> bool {
        let found = self.peek().is_some_and(|byte| byte.is_ascii_digit());
        if found {
            let _ = self.next();
        }
        found
    }

    /// A symbol's name and the scopes around it, up to and including the
    /// `@` that ends them.
    fn qualified_symbol(&mut self) -> Option<()> {
        self.nested(|s| {
            s.unqualified_symbol()?;
            s.scopes()
        })
    }

    /// A type's name and the scopes around it.
    fn qualified_type(&mut self) -> Option<()> {
        self.nested(|s| {
            s.unqualified_type()?;
            s.scopes()
        })
    }

    fn unqualified_type(&mut self) -> Option<()> {
        if self.back_reference() {
            Some(())
        } else if self.eat(b"?$") {
            self.template()
        } else {
            self.simple()
        }
    }

    fn unqualified_symbol(&mut self) -> Option<()> {
        if self.back_reference() {
            Some(())
        } else if self.eat(b"?$") {
            self.template()
        } else if self.eat(b"?") {
            // An operator, a constructor or a destructor.
            if self.eat(b"__") {
                if self.next()? == b'K' {
                    self.simple()?;
                }
            } else {
                let _ = self.eat(b"_");
                self.next()?;
            }
            Some(())
        } else {
            self.simple()
        }
    }

    fn scopes(&mut self) -> Option<()> {
        while !self.eat(b"@") {
            if self.back_reference() {
            } else if self.eat(b"?$") {
                self.template()?;
            } else if self.eat(b"?A") {
                // An anonymous namespace.
                self.until_at()?;
            } else if self.eat(b"?") {
                // A scope in a function: `?<number>?<symbol>`.
                self.number()?;
                if !self.eat(b"?") {
                    return None;
                }
                self.symbol()?;
            } else {
                self.simple()?;
            }
        }
        Some(())
    }

    /// The name and arguments of a template, after its `?$`.
    fn template(&mut self) -> Option<()> {
        self.nested(|s| {
            s.unqualified_symbol()?;
            while !s.eat(b"@") {
                s.template_argument()?;
            }
            Some(())
        })
    }

    fn template_argument(&mut self) -> Option<()> {
        for separator in [&b"$S"[..], b"$$V", b"$$$V", b"$$Z"] {
            if self.eat(separator) {
                return Some(());
            }
        }
        let auto = self.eat(b"$M");
        if auto {
            self.ty()?;
        }
        if self.eat(b"$$Y") {
            return self.qualified_type();
        }
        if self.eat(b"$$B") {
            return self.ty();
        }
        if self.eat(b"$$C") {
            self.qualifiers()?;
            return self.ty();
        }
        // Constants: `$` and a kind, or the kind alone after `$M`.
        let kind = if auto {
            self.next()
        } else if self.rest.starts_with(b"$$") {
            None
        } else if self.eat(b"$") {
            Some(self.next()?)
        } else {
            None
        };
        let Some(kind) = kind else {
            return self.ty();
        };
        let numbers: u32 = match kind {
            b'0' => 1,
            b'1' | b'E' => 0,
            b'H' => 1,
            b'I' | b'F' => 2,
            b'J' | b'G' => 3,
            _ => return None,
        };
        if matches!(kind, b'1' | b'E' | b'H' | b'I' | b'J') && self.peek() == Some(b'?') {
            self.symbol()?;
        }
        for _ in 0..numbers {
            self.number()?;
        }
        Some(())
    }

    /// A whole mangled name, from its `?`.
    fn symbol(&mut self) -> Option<()> {
        self.nested(|s| {
            if !s.eat(b"?") {
                return None;
            }
            if s.eat(b"?@") {
                // The MD5 of a name that was too long.
                return s.until_at().map(|_| ());
            }
            s.qualified_symbol()?;
            let _ = s.eat(CXX_MARK);
            if s.peek().is_some_and(|byte| (b'0'..=b'4').contains(&byte)) {
                let _ = s.next();
                s.ty()?;
                s.pointer_extras();
                return s.qualifiers();
            }
            s.function()
        })
    }

    /// The class and the signature of a function.
    fn function(&mut self) -> Option<()> {
        let _ = self.eat(b"$$J0");
        let class = self.next()?;
        let mut member = false;
        match class {
            b'9' => return Some(()),
            b'A' | b'B' | b'E' | b'F' | b'I' | b'J' | b'M' | b'N' | b'Q' | b'R' | b'U' | b'V' => {
                member = true;
            }
            b'C' | b'D' | b'K' | b'L' | b'S' | b'T' | b'Y' | b'Z' => {}
            b'G' | b'H' | b'O' | b'P' | b'W' | b'X' => {
                member = true;
                self.number()?;
            }
            b'$' => {
                member = true;
                let numbers = if self.eat(b"R") { 4 } else { 2 };
                if !self.next()?.is_ascii_digit() {
                    return None;
                }
                for _ in 0..numbers {
                    self.number()?;
                }
            }
            _ => return None,
        }
        self.signature(member)
    }

    /// A function type: the calling convention, the result, the parameters
    /// and the exception specification.
    fn signature(&mut self, member: bool) -> Option<()> {
        if member {
            self.pointer_extras();
            if !self.eat(b"G") {
                let _ = self.eat(b"H");
            }
            self.qualifiers()?;
        }
        self.next()?;
        if !self.eat(b"@") {
            if self.eat(b"?") {
                self.qualifiers()?;
            }
            self.ty()?;
        }
        if !self.eat(b"X") {
            // `@` ends the list, and `Z` ends one with an ellipsis.
            while !self.eat(b"@") && !self.eat(b"Z") {
                if !self.back_reference() {
                    self.ty()?;
                }
            }
        }
        (self.eat(b"_E") || self.eat(b"Z")).then_some(())
    }

    /// `const` and `volatile`, and whether a member follows.
    fn qualifiers(&mut self) -> Option<()> {
        matches!(self.next()?, b'A'..=b'D' | b'Q'..=b'T').then_some(())
    }

    /// `__ptr64`, `__restrict` and `__unaligned`.
    fn pointer_extras(&mut self) {
        for extra in [&b"E"[..], b"I", b"F"] {
            let _ = self.eat(extra);
        }
    }

    fn ty(&mut self) -> Option<()> {
        self.nested(Self::ty_unchecked)
    }

    fn ty_unchecked(&mut self) -> Option<()> {
        if self.eat(b"$$Q") {
            return self.pointee(false);
        }
        if self.eat(b"$$A8@@") {
            return self.signature(true);
        }
        if self.eat(b"$$A6") {
            return self.signature(false);
        }
        if self.eat(b"$$T") {
            return Some(());
        }
        match self.next()? {
            b'T'..=b'V' => self.qualified_type(),
            b'W' => {
                if !self.eat(b"4") {
                    return None;
                }
                self.qualified_type()
            }
            b'A' => self.pointee(false),
            b'P'..=b'S' => self.pointee(true),
            b'Y' => {
                let dimensions = self.number()?;
                for _ in 0..dimensions {
                    self.number()?;
                }
                if self.eat(b"$$C") {
                    self.qualifiers()?;
                }
                self.ty()
            }
            b'?' => {
                self.unqualified_type()?;
                self.eat(b"@").then_some(())
            }
            b'X' | b'C'..=b'K' | b'M'..=b'O' => Some(()),
            b'_' => matches!(
                self.next()?,
                b'N' | b'J' | b'K' | b'W' | b'Q' | b'S' | b'U' | b'P' | b'T'
            )
            .then_some(()),
            _ => None,
        }
    }

    /// What a pointer or a reference refers to. `member` allows a pointer
    /// to a member.
    fn pointee(&mut self, member: bool) -> Option<()> {
        if self.eat(b"6") {
            return self.signature(false);
        }
        self.pointer_extras();
        if member && self.eat(b"8") {
            self.qualified_type()?;
            return self.signature(true);
        }
        let of_member = matches!(self.peek()?, b'Q'..=b'T');
        self.qualifiers()?;
        if of_member {
            if !member {
                return None;
            }
            self.qualified_type()?;
        }
        self.ty()
    }

    /// A number: one digit for 1 to 10, or hexadecimal in `A` to `P` with
    /// an `@` after it. The magnitude is returned.
    fn number(&mut self) -> Option<u64> {
        let _ = self.eat(b"?");
        let first = self.next()?;
        if first.is_ascii_digit() {
            return Some(u64::from(first.wrapping_sub(b'0')).saturating_add(1));
        }
        let mut value = 0u64;
        let mut digit = first;
        while digit != b'@' {
            if !(b'A'..=b'P').contains(&digit) {
                return None;
            }
            value = value
                .checked_mul(16)?
                .checked_add(u64::from(digit.wrapping_sub(b'A')))?;
            digit = self.next()?;
        }
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(name: Option<Vec<u8>>) -> Option<String> {
        name.map(|name| String::from_utf8(name).unwrap())
    }

    #[test]
    fn c_names() {
        assert_eq!(text(mangle(b"func")).as_deref(), Some("#func"));
        assert_eq!(mangle(b"#func"), None);
        assert_eq!(mangle(b""), None);
        assert_eq!(text(demangle(b"#func")).as_deref(), Some("func"));
        assert_eq!(demangle(b"func"), None);
        assert_eq!(demangle(b"#"), None);
        assert_eq!(plain(b"func"), b"func");
    }

    /// The expected names are Clang's (`--target=arm64ec-windows-msvc`).
    #[test]
    fn cxx_names() {
        for (plain, mangled) in [
            ("?func@@YAHXZ", "?func@@$$hYAHXZ"),
            ("??0C@N@@QEAA@H@Z", "??0C@N@@$$hQEAA@H@Z"),
            ("??1C@N@@QEAA@XZ", "??1C@N@@$$hQEAA@XZ"),
            ("??HC@N@@QEAAHH@Z", "??HC@N@@$$hQEAAHH@Z"),
            ("??_GC@N@@UEAAPEAXI@Z", "??_GC@N@@$$hUEAAPEAXI@Z"),
            ("??$max@H@@YAHHH@Z", "??$max@H@@$$hYAHHH@Z"),
            (
                "??$t@$1?f@@YAXXZ$0BA@@@YAXXZ",
                "??$t@$1?f@@YAXXZ$0BA@@@$$hYAXXZ",
            ),
            (
                "?get@?$V@PEAUS@@$$QEAH$$A6AHD@Z@N@@QEBAHXZ",
                "?get@?$V@PEAUS@@$$QEAH$$A6AHD@Z@N@@$$hQEBAHXZ",
            ),
            (
                "?in@L@?1??f@@YAHPEAH0@Z@QEAAHXZ",
                "?in@L@?1??f@@YAHPEAH0@Z@$$hQEAAHXZ",
            ),
            ("?f@?A0x12345678@@YAXXZ", "?f@?A0x12345678@@$$hYAXXZ"),
            ("?g@@YAXP8C@@EAAXH@Z@Z", "?g@@$$hYAXP8C@@EAAXH@Z@Z"),
        ] {
            assert_eq!(text(mangle(plain.as_bytes())).as_deref(), Some(mangled));
            assert_eq!(text(demangle(mangled.as_bytes())).as_deref(), Some(plain));
            assert_eq!(mangle(mangled.as_bytes()), None);
        }
    }

    #[test]
    fn malformed_cxx_names_are_left_alone() {
        for name in [
            &b"?"[..],
            b"?f",
            b"?@@YAXXZ",
            b"??$f@",
            b"??$f@$@@YAXXZ",
            b"??__K@",
        ] {
            assert_eq!(mangle(name), None, "{}", String::from_utf8_lossy(name));
        }
        assert_eq!(demangle(b"?f@@$$h"), None);
        let deep = [b"?".as_slice(), &b"?$f@".repeat(5000)].concat();
        assert_eq!(mangle(&deep), None);
    }
}
