//! The built-in ELF layout written out as a linker script (`--verbose`).
//!
//! GNU ld's `--verbose` prints the linker script of the selected emulation.
//! qld has no such script for a default link: the layout is the rule table
//! of [`crate::elf::rules`] and the address assignment of
//! [`crate::elf::layout`]. [`for_options`] writes those out as a script —
//! one output section statement per [`OutputRule`], in rule order, with the
//! location counter statements and symbol assignments at the places where
//! the layout starts a segment or defines a symbol — so that what
//! `--verbose` shows is what qld does, and so that the text, passed back
//! with `-T`, gives the same section addresses and symbol values.
//!
//! What a script cannot say the way the built-in layout does it is listed
//! in `docs/compatibility.md` (`--verbose`): boundary symbols around empty
//! sections take the script's value, as in GNU ld.

use std::fmt::Write as _;

use crate::args::{LinkOptions, MagicMode, OutputKind, SeparateCode};
use crate::target::{BinaryFormat, Target};

use super::arch::Arch;
use super::rules::{FileFilter, InputRule, OutputRule, RuleSet, SortMode, Synthetic};
use super::script_layout::matching::synthetic_names;

/// `crtbegin.o`, `crtend.o` and their variants, as GNU ld's scripts name
/// them in `EXCLUDE_FILE`.
const CRT_BEGIN_END: &str = "*crtbegin.o *crtbegin?.o *crtend.o *crtend?.o";

/// Symbols at the start and the end of an output section of the rules
/// (`PROVIDE_HIDDEN`, as [`crate::elf::defined`] defines them).
const SECTION_BOUNDS: &[(&str, &str, Option<&str>)] = &[
    (
        ".preinit_array",
        "__preinit_array_start",
        Some("__preinit_array_end"),
    ),
    (
        ".init_array",
        "__init_array_start",
        Some("__init_array_end"),
    ),
    (
        ".fini_array",
        "__fini_array_start",
        Some("__fini_array_end"),
    ),
    (".tdata", "__tdata_start", None),
    (".ARM.exidx", "__exidx_start", Some("__exidx_end")),
];

/// The target `--verbose` describes: `-m`, else the default target, with
/// `-EB`/`-EL` as [`crate::args::print::output_format_name`] applies them.
fn target_of(options: &LinkOptions) -> Target {
    let mut target = options.target.unwrap_or_else(super::target::default_target);
    if let Some(endian) = options.endian
        && crate::args::print::bi_endian(target.arch)
    {
        target.endian = endian;
    }
    target
}

/// The built-in layout of the link `options` describes, as a linker
/// script, or `None` when the output is not an ELF file of an architecture
/// qld links (PE/COFF and Mach-O layouts are not scripts).
///
/// The target is the `-m` emulation, else the default target: as in GNU
/// ld, the inputs are not looked at.
#[must_use]
pub fn for_options(options: &LinkOptions) -> Option<String> {
    let target = target_of(options);
    if target.format != BinaryFormat::Elf {
        return None;
    }
    let arch = Arch::from_target(target)?;
    if options.kind == OutputKind::Relocatable {
        return Some(relocatable(arch));
    }
    Some(Writer::new(options, arch, target).script())
}

/// The layout of `-r` output: GNU ld's `elf_x86_64.xr` order on x86-64,
/// and the order of first appearance elsewhere.
fn relocatable(arch: Arch) -> String {
    let mut text = String::from("/* Script for -r */\n");
    if arch == Arch::X86_64 {
        text.push_str(super::script_layout::defaults::relocatable_script());
    } else {
        text.push_str(
            "/* Sections keep their names and are written in the order in which\n   \
             the inputs first name them. */\n",
        );
    }
    text
}

/// What the layout does with a rule's sections.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Region {
    /// Read-only, before the code: headers, notes, dynamic tables.
    Headers,
    /// Executable.
    Text,
    /// Read-only data.
    Rodata,
    /// Writable and read-only after relocation (`-z relro`).
    Relro,
    /// Writable.
    Data,
    /// Not allocated.
    NonAlloc,
}

struct Writer<'o> {
    options: &'o LinkOptions,
    arch: Arch,
    target: Target,
    rules: &'static [OutputRule],
    text: String,
    /// Code gets its own segment (`-z separate-code`).
    separate: bool,
    /// Segments start on page boundaries (not `-N` or `-n`).
    paged: bool,
}

impl<'o> Writer<'o> {
    fn new(options: &'o LinkOptions, arch: Arch, target: Target) -> Self {
        let default = if arch.separate_code_by_default() {
            SeparateCode::Code
        } else {
            SeparateCode::None
        };
        Self {
            options,
            arch,
            target,
            rules: RuleSet::default_rules_for(arch).outputs,
            text: String::with_capacity(8192),
            separate: options.separate_code.unwrap_or(default) != SeparateCode::None,
            paged: options.magic == MagicMode::Normal,
        }
    }

    fn line(&mut self, line: &str) {
        self.text.push_str("  ");
        self.text.push_str(line);
        self.text.push('\n');
    }

    /// The options the layout depends on, as GNU ld names its variants.
    fn variant(&self) -> String {
        let mut variant = String::new();
        match self.options.kind {
            OutputKind::Shared => variant.push_str(" -shared"),
            OutputKind::Pie | OutputKind::StaticPie => variant.push_str(" -pie"),
            _ => {}
        }
        match self.options.magic {
            MagicMode::Omagic => variant.push_str(" -N"),
            MagicMode::Nmagic => variant.push_str(" -n"),
            _ => {}
        }
        if self.separate {
            variant.push_str(" -z separate-code");
        }
        if self.options.relro {
            variant.push_str(" -z relro");
        }
        if self.options.bind_now {
            variant.push_str(" -z now");
        }
        if variant.is_empty() {
            variant.push_str(" the default layout");
        }
        variant
    }

    /// Which region each rule belongs to, from its place in the table:
    /// code runs from `.init` to `.fini`, the RELRO rules are marked, and
    /// what follows `.comment` is not allocated.
    fn regions(&self) -> Vec<Region> {
        let mut region = Region::Headers;
        let mut after_fini = false;
        self.rules
            .iter()
            .map(|rule| {
                if after_fini {
                    region = Region::Rodata;
                    after_fini = false;
                }
                match rule.name {
                    ".init" => region = Region::Text,
                    ".fini" => after_fini = true,
                    _ => {}
                }
                if rule.relro {
                    region = Region::Relro;
                } else if region == Region::Relro {
                    region = Region::Data;
                }
                if rule.synthetic == Synthetic::Comment {
                    region = Region::NonAlloc;
                }
                region
            })
            .collect()
    }

    fn script(mut self) -> String {
        let pic = matches!(
            self.options.kind,
            OutputKind::Pie | OutputKind::Shared | OutputKind::StaticPie
        );
        let executable = self.options.kind != OutputKind::Shared;
        let base = if pic { 0 } else { self.arch.default_base() };
        let base = self.options.image_base.unwrap_or(base);
        let word = self.arch.kind().word_size();
        let page = "CONSTANT (MAXPAGESIZE)";

        let _ = writeln!(self.text, "/* Script for{} */", self.variant());
        let _ = writeln!(
            self.text,
            "/* The built-in layout of qld for -m {}, written as a linker script:\n   \
             passed back with -T, it gives the same section addresses. */",
            self.arch.emulation()
        );
        let _ = writeln!(
            self.text,
            "OUTPUT_FORMAT(\"{}\")",
            crate::args::print::bfd_target_name(self.target)
        );
        // A shared object has no entry point unless `-e` names one.
        if executable {
            self.text.push_str("ENTRY(_start)\n");
        }
        self.text.push_str("SECTIONS\n{\n");
        self.line(&format!(
            "PROVIDE_HIDDEN (__executable_start = SEGMENT_START(\"text-segment\", {base:#x}));"
        ));
        self.line(&format!(
            ". = SEGMENT_START(\"text-segment\", {base:#x}) + SIZEOF_HEADERS;"
        ));

        let regions = self.regions();
        let mut previous = Region::Headers;
        for (index, rule) in self.rules.iter().enumerate() {
            let region = regions.get(index).copied().unwrap_or(Region::NonAlloc);
            if region != previous {
                self.leave(previous, region, word);
                self.enter(region, page);
                previous = region;
            }
            // `.bss` starts the zero-initialized data; the large-model
            // sections after it each start a segment of their own.
            let mut address = String::new();
            match rule.name {
                ".bss" => {
                    self.assign(executable, "_edata");
                    self.line("PROVIDE (edata = .);");
                    self.line(". = ALIGN(ALIGNOF(NEXT_SECTION));");
                    self.assign(executable, "__bss_start");
                    if self.boundary_symbols() {
                        self.assign(executable, "__bss_start__");
                    }
                }
                ".lrodata" if self.paged => address = format!(" ALIGN({page})"),
                ".ldata" if self.paged => {
                    address = format!(" ALIGN({page}) + (. & ({page} - 1))");
                }
                _ => {}
            }
            if region == Region::NonAlloc {
                address = " 0".to_owned();
            }
            self.section(rule, &address);
        }
        if previous != Region::NonAlloc {
            self.leave(previous, Region::NonAlloc, word);
        }
        self.line(
            "/DISCARD/ : { *(.note.GNU-stack) *(.gnu_debuglink) *(.gnu.lto_*) *(.gnu_object_only) }",
        );
        self.text.push_str("}\n");
        self.text
    }

    /// Whether the AArch64 and Arm boundary symbols are defined
    /// (`__bss_start__`, `__bss_end__`, `__end__`).
    fn boundary_symbols(&self) -> bool {
        matches!(self.arch, Arch::AArch64 | Arch::Arm)
    }

    /// Whether `.got.plt` is part of `.got`.
    fn got_plt_in_got(&self) -> bool {
        self.options.bind_now
    }

    /// `name = .;` in an executable, where the symbol is always defined;
    /// `PROVIDE` in a shared object.
    fn assign(&mut self, executable: bool, name: &str) {
        if executable {
            self.line(&format!("{name} = .;"));
        } else {
            self.line(&format!("PROVIDE ({name} = .);"));
        }
    }

    /// The statements after the last rule of `region`.
    fn leave(&mut self, region: Region, next: Region, word: u64) {
        // The end of the code: of the executable sections, or, when
        // read-only data shares their segment, of the segment.
        let text_ends = if self.separate {
            region == Region::Text
        } else {
            matches!(region, Region::Text | Region::Rodata)
                && matches!(next, Region::Relro | Region::Data | Region::NonAlloc)
        };
        if text_ends {
            self.line("PROVIDE (__etext = .);");
            self.line("PROVIDE (_etext = .);");
            self.line("PROVIDE (etext = .);");
        }
        if region == Region::Relro && self.options.magic != MagicMode::Omagic {
            self.line(". = DATA_SEGMENT_RELRO_END (0, .);");
        }
        if next == Region::NonAlloc {
            let executable = self.options.kind != OutputKind::Shared;
            self.line(&format!(". = ALIGN({word});"));
            self.assign(executable, "_end");
            self.line("PROVIDE (end = .);");
            if self.boundary_symbols() {
                for name in ["_bss_end__", "__bss_end__", "__end__"] {
                    self.assign(executable, name);
                }
            }
            if self.options.magic != MagicMode::Omagic {
                self.line(". = DATA_SEGMENT_END (.);");
            }
        }
    }

    /// The statements before the first rule of `region`: where the layout
    /// starts a new segment.
    fn enter(&mut self, region: Region, page: &str) {
        match region {
            Region::Text | Region::Rodata if self.separate && self.paged => {
                self.line(&format!(". = ALIGN({page});"));
            }
            Region::Relro | Region::Data if self.options.magic != MagicMode::Omagic => {
                // Only the first of the two starts the data segment.
                if !self.text.contains("DATA_SEGMENT_ALIGN") {
                    if region == Region::Relro && self.options.relro && self.paged {
                        self.relro_start(page);
                    }
                    self.line(&format!(". = DATA_SEGMENT_ALIGN ({page}, {page});"));
                }
            }
            _ => {}
        }
    }

    /// Where the search for the start of the RELRO region begins.
    ///
    /// `DATA_SEGMENT_ALIGN` and `DATA_SEGMENT_RELRO_END` lay the RELRO
    /// sections out from the next page boundary and then move them up so
    /// that they end on one. The built-in layout does the same from the
    /// next page boundary plus the offset in the page, where a data
    /// segment without RELRO starts, so the first boundary they can end on
    /// may be one page further. This statement moves the location counter
    /// to the boundary from which `DATA_SEGMENT_ALIGN` arrives at that
    /// end: the end (the start in the built-in layout plus the size of the
    /// sections, laid out backwards, rounded up to a page) less their
    /// size, laid out forwards, in pages.
    fn relro_start(&mut self, page: &str) {
        let sections: Vec<&str> = self
            .rules
            .iter()
            .filter(|rule| rule.relro)
            .map(|rule| rule.name)
            .collect();
        // `.tbss` takes no address space.
        let sized: Vec<&str> = sections
            .iter()
            .copied()
            .filter(|name| *name != ".tbss")
            .collect();
        let align = |name: &str| format!("MAX(ALIGNOF({name}), 1)");
        let any: Vec<String> = sections
            .iter()
            .map(|name| format!("SIZEOF({name})"))
            .collect();
        let mut backwards = String::from("0");
        for name in sized.iter().rev() {
            backwards = format!("ALIGN({backwards} + SIZEOF({name}), {})", align(name));
        }
        let mut forwards = String::from("0");
        for name in &sized {
            forwards = format!("ALIGN({forwards}, {}) + SIZEOF({name})", align(name));
        }
        self.line("/* Start the RELRO sections where they end on a page boundary. */");
        self.line(&format!(". = ({}) != 0", any.join(" + ")));
        self.line(&format!(
            "  ? ALIGN(ALIGN({page}) + (. & ({page} - 1)) + {backwards}, {page})"
        ));
        self.line(&format!("    - ALIGN({forwards}, {page})"));
        self.line("  : .;");
    }

    /// One output section statement.
    fn section(&mut self, rule: &OutputRule, address: &str) {
        let mut body: Vec<String> = Vec::new();
        let bounds = SECTION_BOUNDS
            .iter()
            .find(|(name, ..)| *name == rule.name)
            .copied();
        // The Arm exception index is bounded from outside the section, so
        // that the symbols have a value when there is none.
        let outside = rule.name == ".ARM.exidx";
        if let Some((_, start, _)) = bounds {
            let statement = format!("PROVIDE_HIDDEN ({start} = .);");
            if outside {
                self.line(&statement);
            } else {
                body.push(statement);
            }
        }

        // Linker-generated contents the patterns do not name go first.
        let named = |name: &str| {
            rule.inputs
                .iter()
                .any(|input| input.patterns.contains(&name))
        };
        let mut generated: Vec<&str> = Vec::new();
        for dynamic in [true, false] {
            for name in synthetic_names(rule.synthetic, dynamic) {
                if let Ok(name) = std::str::from_utf8(name)
                    && !named(name)
                    && !generated.contains(&name)
                {
                    generated.push(name);
                }
            }
        }
        if rule.inputs.is_empty() && !generated.contains(&rule.name) {
            generated.push(rule.name);
        }
        // `-z now`: the PLT's GOT slots are bound at load time, so they
        // go first in `.got`, inside the RELRO region.
        if rule.synthetic == Synthetic::Got && self.got_plt_in_got() {
            generated.insert(0, ".got.plt");
            generated.insert(1, ".igot.plt");
        }
        if !generated.is_empty() {
            body.push(format!("*({})", generated.join(" ")));
        }
        let iplt = rule.synthetic == Synthetic::RelaPlt
            && matches!(
                self.options.kind,
                OutputKind::Executable | OutputKind::StaticExecutable
            );
        for (index, input) in rule.inputs.iter().enumerate() {
            // The IRELATIVE relocations of a static executable are the
            // last description of `.rela.plt`.
            let bounded = iplt && index.saturating_add(1) == rule.inputs.len();
            if bounded {
                body.push("PROVIDE_HIDDEN (__rela_iplt_start = .);".into());
                body.push("PROVIDE_HIDDEN (__rel_iplt_start = .);".into());
            }
            for description in descriptions(input) {
                body.push(if rule.keep {
                    format!("KEEP ({description})")
                } else {
                    description
                });
            }
            if bounded {
                body.push("PROVIDE_HIDDEN (__rela_iplt_end = .);".into());
                body.push("PROVIDE_HIDDEN (__rel_iplt_end = .);".into());
            }
        }
        match rule.synthetic {
            // The common symbols end `.bss`.
            Synthetic::DynBss => body.push("*(COMMON)".into()),
            Synthetic::Comment => body.push("LINKER_VERSION;".into()),
            _ => {}
        }
        if let Some((_, _, Some(end))) = bounds
            && !outside
        {
            body.push(format!("PROVIDE_HIDDEN ({end} = .);"));
        }

        let kind = if rule.synthetic == Synthetic::Comment {
            " (INFO)"
        } else {
            ""
        };
        // `PT_TLS` starts on a boundary of its own alignment, which is
        // `.tbss`'s when that is the larger one.
        let align = if rule.name == ".tdata" {
            " ALIGN(MAX(ALIGNOF(.tbss), 1))"
        } else {
            ""
        };
        let head = format!("{:<15}{address}{kind} :{align}", rule.name);
        if body.len() <= 1 {
            self.line(&format!("{head} {{ {} }}", body.join(" ")));
        } else {
            self.line(&head);
            self.line("{");
            for statement in &body {
                self.line(&format!("  {statement}"));
            }
            self.line("}");
        }
        if outside && let Some((_, _, Some(end))) = bounds {
            self.line(&format!("PROVIDE_HIDDEN ({end} = .);"));
        }
    }
}

/// The input section descriptions of one rule.
fn descriptions(input: &InputRule) -> Vec<String> {
    let sorted = |pattern: &str| match input.sort {
        SortMode::None => pattern.to_owned(),
        SortMode::Name => format!("SORT_BY_NAME({pattern})"),
        SortMode::InitPriority => format!("SORT_BY_INIT_PRIORITY({pattern})"),
    };
    match input.files {
        FileFilter::Any => {
            let patterns: Vec<String> = input.patterns.iter().map(|p| sorted(p)).collect();
            vec![format!("*({})", patterns.join(" "))]
        }
        FileFilter::NotCrtBeginEnd => {
            // The exclusion is for `.ctors` and `.dtors` only, which GNU
            // ld writes after `EXCLUDE_FILE`.
            let excluded = |p: &&&str| matches!(**p, ".ctors" | ".dtors");
            let mut patterns: Vec<String> = input
                .patterns
                .iter()
                .filter(|p| !excluded(p))
                .map(|p| sorted(p))
                .collect();
            let rest: Vec<String> = input
                .patterns
                .iter()
                .filter(excluded)
                .map(|p| sorted(p))
                .collect();
            if !rest.is_empty() {
                patterns.push(format!(
                    "EXCLUDE_FILE ({CRT_BEGIN_END} ) {}",
                    rest.join(" ")
                ));
            }
            vec![format!("*({})", patterns.join(" "))]
        }
        FileFilter::CrtBegin => {
            let patterns: Vec<String> = input.patterns.iter().map(|p| sorted(p)).collect();
            let patterns = patterns.join(" ");
            vec![
                format!("*crtbegin.o({patterns})"),
                format!("*crtbegin?.o({patterns})"),
            ]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::{NoIncludes, parse_script};
    use std::path::Path;

    /// Every emulation, output kind and layout option gives a script the
    /// parser accepts.
    #[test]
    fn every_variant_parses() {
        let mut count = 0;
        for (name, target) in crate::args::emulation::EMULATIONS {
            for kind in [
                OutputKind::Executable,
                OutputKind::StaticExecutable,
                OutputKind::Pie,
                OutputKind::Shared,
                OutputKind::Relocatable,
            ] {
                for magic in [MagicMode::Normal, MagicMode::Nmagic, MagicMode::Omagic] {
                    for separate in [None, Some(SeparateCode::None), Some(SeparateCode::Code)] {
                        let mut options = LinkOptions::new();
                        options.target = Some(*target);
                        options.kind = kind;
                        options.magic = magic;
                        options.separate_code = separate;
                        let Some(text) = for_options(&options) else {
                            assert!(
                                target.format != BinaryFormat::Elf
                                    || Arch::from_target(*target).is_none(),
                                "{name}"
                            );
                            continue;
                        };
                        parse_script(text.as_bytes(), Path::new("default"), &mut NoIncludes)
                            .unwrap_or_else(|e| panic!("{name}: {e}\n{text}"));
                        count += 1;
                    }
                }
            }
        }
        assert!(count > 100, "{count}");
    }

    /// The script names every output section of the rules, in rule order.
    #[test]
    fn every_rule_is_a_statement() {
        let options = LinkOptions::new();
        let text = Writer::new(&options, Arch::X86_64, Target::X86_64_LINUX).script();
        let mut at = 0;
        for rule in crate::elf::rules::DEFAULT_RULES {
            let found = text[at..]
                .lines()
                .position(|line| line.trim_start().starts_with(rule.name))
                .unwrap_or_else(|| panic!("{} is missing or out of order\n{text}", rule.name));
            at += text[at..]
                .lines()
                .take(found + 1)
                .map(|line| line.len() + 1)
                .sum::<usize>();
        }
        assert!(text.contains("-z separate-code"), "{text}");
        assert!(text.contains("SEGMENT_START(\"text-segment\", 0x400000)"));
    }

    /// The architecture's own rules and addresses are the ones written.
    #[test]
    fn architectures_differ() {
        let script = |emulation: &str| {
            let mut options = LinkOptions::new();
            options.target = crate::args::emulation::lookup(emulation);
            for_options(&options).unwrap()
        };
        let i386 = script("elf_i386");
        assert!(i386.contains(".rel.dyn"), "{i386}");
        assert!(i386.contains("0x8048000"), "{i386}");
        assert!(i386.contains("OUTPUT_FORMAT(\"elf32-i386\")"), "{i386}");
        let arm = script("armelf_linux_eabi");
        assert!(arm.contains("__exidx_start"), "{arm}");
        assert!(arm.contains("__bss_end__"), "{arm}");
        let aarch64 = script("aarch64linux");
        assert!(!aarch64.contains("-z separate-code"), "{aarch64}");
        assert!(aarch64.contains("elf64-littleaarch64"), "{aarch64}");
        assert!(
            for_options(&{
                let mut options = LinkOptions::new();
                options.target = crate::args::emulation::lookup("i386pep");
                options
            })
            .is_none()
        );
    }
}
