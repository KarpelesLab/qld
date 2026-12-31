//! The built-in x86-64 layout as a linker script, and the built-in
//! layouts of relocatable output ([`relocatable_script`]).
//!
//! When the script engine runs without a `-T` script that replaces the
//! default layout (implicit scripts, `INSERT`, `-Ttext`, `-N`, ...), this
//! script is the base it works on. It follows GNU ld's `elf_x86_64` scripts
//! (`ld --verbose`), with the same variants: executables start at
//! `0x400000`, position-independent outputs at 0; `-z separate-code` puts
//! page boundaries around the code; `-N` and `-n` drop page alignment;
//! `-z now` moves `.got.plt` into `.got`. The section list and its patterns
//! are the ones [`crate::elf::rules::DEFAULT_RULES`] encodes.

use std::fmt::Write as _;

use crate::args::{LinkOptions, MagicMode, OutputKind, SeparateCode};
use crate::elf::arch::Arch;

/// The default script text for `options`.
#[must_use]
pub fn default_script(options: &LinkOptions) -> String {
    let pic = matches!(
        options.kind,
        OutputKind::Pie | OutputKind::Shared | OutputKind::StaticPie
    );
    let shared = options.kind == OutputKind::Shared;
    let paged = options.magic == MagicMode::Normal;
    // -n keeps the data segment alignment; -N drops it.
    let data_segment = options.magic != MagicMode::Omagic;
    let separate =
        paged && options.separate_code.unwrap_or(SeparateCode::Code) != SeparateCode::None;
    let base = if pic { "0" } else { "0x400000" };
    let mut s = String::with_capacity(8192);
    let _ = writeln!(
        s,
        "OUTPUT_FORMAT(\"elf64-x86-64\")\nOUTPUT_ARCH(i386:x86-64)\nSECTIONS\n{{"
    );
    if !shared {
        let _ = writeln!(
            s,
            "PROVIDE (__executable_start = SEGMENT_START(\"text-segment\", {base}));"
        );
    }
    let _ = writeln!(
        s,
        ". = SEGMENT_START(\"text-segment\", {base}) + SIZEOF_HEADERS;"
    );
    s.push_str(".note.gnu.build-id : { *(.note.gnu.build-id) }\n");
    if !shared {
        s.push_str(".interp : { *(.interp) }\n");
    }
    s.push_str(
        ".hash : { *(.hash) }
.gnu.hash : { *(.gnu.hash) }
.dynsym : { *(.dynsym) }
.dynstr : { *(.dynstr) }
.gnu.version : { *(.gnu.version) }
.gnu.version_d : { *(.gnu.version_d) }
.gnu.version_r : { *(.gnu.version_r) }
",
    );
    let rela_groups: [(&str, &str); 17] = [
        (".rela.init", "*(.rela.init)"),
        (
            ".rela.text",
            "*(.rela.text .rela.text.* .rela.gnu.linkonce.t.*)",
        ),
        (".rela.fini", "*(.rela.fini)"),
        (
            ".rela.rodata",
            "*(.rela.rodata .rela.rodata.* .rela.gnu.linkonce.r.*)",
        ),
        (
            ".rela.data.rel.ro",
            "*(.rela.data.rel.ro .rela.data.rel.ro.* .rela.gnu.linkonce.d.rel.ro.*)",
        ),
        (
            ".rela.data",
            "*(.rela.data .rela.data.* .rela.gnu.linkonce.d.*)",
        ),
        (
            ".rela.tdata",
            "*(.rela.tdata .rela.tdata.* .rela.gnu.linkonce.td.*)",
        ),
        (
            ".rela.tbss",
            "*(.rela.tbss .rela.tbss.* .rela.gnu.linkonce.tb.*)",
        ),
        (".rela.ctors", "*(.rela.ctors)"),
        (".rela.dtors", "*(.rela.dtors)"),
        (".rela.got", "*(.rela.got)"),
        (".rela.tls", "*(.rela.tls)"),
        (
            ".rela.bss",
            "*(.rela.bss .rela.bss.* .rela.gnu.linkonce.b.*)",
        ),
        (
            ".rela.ldata",
            "*(.rela.ldata .rela.ldata.* .rela.gnu.linkonce.l.*)",
        ),
        (
            ".rela.lbss",
            "*(.rela.lbss .rela.lbss.* .rela.gnu.linkonce.lb.*)",
        ),
        (
            ".rela.lrodata",
            "*(.rela.lrodata .rela.lrodata.* .rela.gnu.linkonce.lr.*)",
        ),
        (".rela.ifunc", "*(.rela.ifunc)"),
    ];
    if paged {
        s.push_str(".rela.dyn : {\n");
        for (name, patterns) in rela_groups {
            if name != ".rela.data.rel.ro" {
                let _ = writeln!(s, "  {patterns}");
            }
        }
        s.push_str("}\n");
    } else {
        for (name, patterns) in rela_groups {
            let _ = writeln!(s, "{name} : {{ {patterns} }}");
        }
    }
    if pic {
        s.push_str(".rela.plt : { *(.rela.plt) *(.rela.iplt) }\n");
    } else {
        s.push_str(
            ".rela.plt : { *(.rela.plt) PROVIDE_HIDDEN (__rela_iplt_start = .); *(.rela.iplt) PROVIDE_HIDDEN (__rela_iplt_end = .); }\n",
        );
    }
    s.push_str(".relr.dyn : { *(.relr.dyn) }\n");
    if separate {
        s.push_str(". = ALIGN(CONSTANT (MAXPAGESIZE));\n");
    }
    s.push_str(
        ".init : { KEEP (*(SORT_NONE(.init))) }
.plt : { *(.plt) *(.iplt) }
.plt.got : { *(.plt.got) }
.plt.sec : { *(.plt.sec) }
.text : {
  *(.text.unlikely .text.*_unlikely .text.unlikely.*)
  *(.text.exit .text.exit.*)
  *(.text.startup .text.startup.*)
  *(.text.hot .text.hot.*)
  *(SORT(.text.sorted.*))
  *(.text .stub .text.* .gnu.linkonce.t.*)
  *(.gnu.warning)
}
.fini : { KEEP (*(SORT_NONE(.fini))) }
PROVIDE (__etext = .);
PROVIDE (_etext = .);
PROVIDE (etext = .);
",
    );
    if separate {
        s.push_str(
            ". = ALIGN(CONSTANT (MAXPAGESIZE));
. = SEGMENT_START(\"rodata-segment\", ALIGN(CONSTANT (MAXPAGESIZE)) + (. & (CONSTANT (MAXPAGESIZE) - 1)));
",
        );
    }
    s.push_str(
        ".rodata : { *(.rodata .rodata.* .gnu.linkonce.r.*) }
.rodata1 : { *(.rodata1) }
.eh_frame_hdr : { *(.eh_frame_hdr) *(.eh_frame_entry .eh_frame_entry.*) }
.eh_frame : ONLY_IF_RO { KEEP (*(.eh_frame)) *(.eh_frame.*) }
.sframe : ONLY_IF_RO { KEEP (*(.sframe)) *(.sframe.*) }
.gcc_except_table : ONLY_IF_RO { *(.gcc_except_table .gcc_except_table.*) }
.gnu_extab : ONLY_IF_RO { *(.gnu_extab*) }
.exception_ranges : ONLY_IF_RO { *(.exception_ranges*) }
.note.build-id : { *(.note.build-id) }
.note.GNU-stack : { *(.note.GNU-stack) }
.note.gnu.property : { *(.note.gnu.property) }
.note.ABI-tag : { *(.note.ABI-tag) }
.note.package : { *(.note.package) }
.note.dlopen : { *(.note.dlopen) }
.note.netbsd.ident : { *(.note.netbsd.ident) }
.note.openbsd.ident : { *(.note.openbsd.ident) }
",
    );
    if data_segment {
        s.push_str(". = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));\n");
    } else {
        s.push_str(". = .;\n");
    }
    s.push_str(
        ".eh_frame : ONLY_IF_RW { KEEP (*(.eh_frame)) *(.eh_frame.*) }
.sframe : ONLY_IF_RW { KEEP (*(.sframe)) *(.sframe.*) }
.gnu_extab : ONLY_IF_RW { *(.gnu_extab) }
.gcc_except_table : ONLY_IF_RW { *(.gcc_except_table .gcc_except_table.*) }
.exception_ranges : ONLY_IF_RW { *(.exception_ranges*) }
",
    );
    let hidden = |s: &mut String, name: &str| {
        if !shared {
            let _ = write!(s, "PROVIDE_HIDDEN ({name} = .); ");
        }
    };
    s.push_str(".tdata : { ");
    hidden(&mut s, "__tdata_start");
    s.push_str("*(.tdata .tdata.* .gnu.linkonce.td.*) }\n");
    s.push_str(".tbss : { *(.tbss .tbss.* .gnu.linkonce.tb.*) *(.tcommon) }\n");
    s.push_str(".preinit_array : { ");
    hidden(&mut s, "__preinit_array_start");
    s.push_str("KEEP (*(.preinit_array)) ");
    hidden(&mut s, "__preinit_array_end");
    s.push_str("}\n.init_array : { ");
    hidden(&mut s, "__init_array_start");
    s.push_str(
        "KEEP (*(SORT_BY_INIT_PRIORITY(.init_array.*) SORT_BY_INIT_PRIORITY(.ctors.*))) \
         KEEP (*(.init_array EXCLUDE_FILE (*crtbegin.o *crtbegin?.o *crtend.o *crtend?.o ) .ctors)) ",
    );
    hidden(&mut s, "__init_array_end");
    s.push_str("}\n.fini_array : { ");
    hidden(&mut s, "__fini_array_start");
    s.push_str(
        "KEEP (*(SORT_BY_INIT_PRIORITY(.fini_array.*) SORT_BY_INIT_PRIORITY(.dtors.*))) \
         KEEP (*(.fini_array EXCLUDE_FILE (*crtbegin.o *crtbegin?.o *crtend.o *crtend?.o ) .dtors)) ",
    );
    hidden(&mut s, "__fini_array_end");
    s.push_str("}\n");
    s.push_str(
        ".ctors : {
  KEEP (*crtbegin.o(.ctors))
  KEEP (*crtbegin?.o(.ctors))
  KEEP (*(EXCLUDE_FILE (*crtend.o *crtend?.o ) .ctors))
  KEEP (*(SORT(.ctors.*)))
  KEEP (*(.ctors))
}
.dtors : {
  KEEP (*crtbegin.o(.dtors))
  KEEP (*crtbegin?.o(.dtors))
  KEEP (*(EXCLUDE_FILE (*crtend.o *crtend?.o ) .dtors))
  KEEP (*(SORT(.dtors.*)))
  KEEP (*(.dtors))
}
.jcr : { KEEP (*(.jcr)) }
.data.rel.ro : { *(.data.rel.ro.local* .gnu.linkonce.d.rel.ro.local.*) *(.data.rel.ro .data.rel.ro.* .gnu.linkonce.d.rel.ro.*) }
.dynamic : { *(.dynamic) }
",
    );
    if options.bind_now && options.relro {
        s.push_str(".got : { *(.got.plt) *(.igot.plt) *(.got .toc) *(.igot) }\n");
        if data_segment {
            s.push_str(". = DATA_SEGMENT_RELRO_END (0, .);\n");
        }
    } else {
        s.push_str(".got : { *(.got .toc) *(.igot) }\n");
        if data_segment {
            s.push_str(". = DATA_SEGMENT_RELRO_END (SIZEOF (.got.plt) >= 24 ? 24 : 0, .);\n");
        }
        s.push_str(".got.plt : { *(.got.plt) *(.igot.plt) }\n");
    }
    s.push_str(
        ".data : { *(.data .data.* .gnu.linkonce.d.*) SORT(CONSTRUCTORS) }
.data1 : { *(.data1) }
",
    );
    if shared {
        s.push_str("PROVIDE (_edata = .);\n");
    } else {
        s.push_str("_edata = .;\n");
    }
    s.push_str("PROVIDE (edata = .);\n. = ALIGN(ALIGNOF(NEXT_SECTION));\n");
    if shared {
        s.push_str("PROVIDE (__bss_start = .);\n");
    } else {
        s.push_str("__bss_start = .;\n");
    }
    s.push_str(
        ".bss : {
  *(.dynbss)
  *(.bss .bss.* .gnu.linkonce.b.*)
  *(COMMON)
  . = ALIGN(. != 0 ? 64 / 8 : 1);
}
.lbss : {
  *(.dynlbss)
  *(.lbss .lbss.* .gnu.linkonce.lb.*)
  *(LARGE_COMMON)
}
. = ALIGN(64 / 8);
. = SEGMENT_START(\"ldata-segment\", .);
",
    );
    s.push_str(
        ".lrodata ALIGN(CONSTANT (MAXPAGESIZE)) + (. & (CONSTANT (MAXPAGESIZE) - 1)) : { *(.lrodata .lrodata.* .gnu.linkonce.lr.*) }
.ldata ALIGN(CONSTANT (MAXPAGESIZE)) + (. & (CONSTANT (MAXPAGESIZE) - 1)) : { *(.ldata .ldata.* .gnu.linkonce.l.*) . = ALIGN(. != 0 ? 64 / 8 : 1); }
",
    );
    s.push_str(". = ALIGN(64 / 8);\n");
    if shared {
        s.push_str("PROVIDE (_end = .);\n");
    } else {
        s.push_str("_end = .;\n");
    }
    s.push_str("PROVIDE (end = .);\n");
    if data_segment {
        s.push_str(". = DATA_SEGMENT_END (.);\n");
    }
    s.push_str(
        ".stab 0 : { *(.stab) }
.stabstr 0 : { *(.stabstr) }
.stab.excl 0 : { *(.stab.excl) }
.stab.exclstr 0 : { *(.stab.exclstr) }
.stab.index 0 : { *(.stab.index) }
.stab.indexstr 0 : { *(.stab.indexstr) }
.comment 0 (INFO) : { *(.comment); LINKER_VERSION; }
.gnu.build.attributes : { *(.gnu.build.attributes .gnu.build.attributes.*) }
",
    );
    for name in [
        ".debug",
        ".line",
        ".debug_srcinfo",
        ".debug_sfnames",
        ".debug_aranges",
        ".debug_pubnames",
    ] {
        let _ = writeln!(s, "{name} 0 : {{ *({name}) }}");
    }
    s.push_str(".debug_info 0 : { *(.debug_info .gnu.linkonce.wi.*) }\n");
    s.push_str(".debug_abbrev 0 : { *(.debug_abbrev) }\n");
    s.push_str(".debug_line 0 : { *(.debug_line .debug_line.* .debug_line_end) }\n");
    for name in [
        ".debug_frame",
        ".debug_str",
        ".debug_loc",
        ".debug_macinfo",
        ".debug_weaknames",
        ".debug_funcnames",
        ".debug_typenames",
        ".debug_varnames",
        ".debug_pubtypes",
        ".debug_ranges",
        ".debug_addr",
        ".debug_line_str",
        ".debug_loclists",
        ".debug_macro",
        ".debug_names",
        ".debug_rnglists",
        ".debug_str_offsets",
        ".debug_sup",
    ] {
        let _ = writeln!(s, "{name} 0 : {{ *({name}) }}");
    }
    s.push_str(
        ".gnu.attributes 0 : { KEEP (*(.gnu.attributes)) }
/DISCARD/ : { *(.note.GNU-stack) *(.gnu_debuglink) *(.gnu.lto_*) *(.gnu_object_only) }
}
",
    );
    s
}

/// The built-in layout of relocatable output (`-r`) for `arch`, after GNU
/// ld's per-emulation `.xr` scripts: every output section at address 0, in
/// GNU ld's order, with `-r`'s narrower patterns (`.text.*` sections stay
/// apart); what it does not name is an orphan, written after it in input
/// order. `None` for the architectures whose `-r` output keeps the order
/// of first appearance (no GNU linker for them was at hand to compare
/// with).
///
/// The x86 family and 32-bit Arm have one: `elf_x86_64.xr`, `elf_i386.xr`
/// (no large-model sections), `elf32_x86_64.xr`, `armelf_linux_eabi.xr`
/// and, with `embedded` (a bare-metal emulation such as `-m armelf`),
/// `armelf.xr`, which adds `.persistent`, `.noinit` and `.stack`.
#[must_use]
pub fn relocatable_script(arch: Arch, embedded: bool) -> Option<String> {
    let arm = arch.is_arm();
    let x86 = matches!(arch, Arch::X86_64 | Arch::I386 | Arch::X32);
    if !arm && !x86 {
        return None;
    }
    let large = matches!(arch, Arch::X86_64 | Arch::X32);
    let embedded = embedded && arm;
    let mut s = String::with_capacity(8192);
    s.push_str("SECTIONS\n{\n");
    let plain = |s: &mut String, name: &str| {
        let _ = writeln!(s, "{name} 0 : {{ *({name}) }}");
    };
    let keep = |s: &mut String, name: &str| {
        let _ = writeln!(s, "{name} 0 : {{ KEEP (*({name})) }}");
    };
    for name in [
        ".note.gnu.build-id",
        ".interp",
        ".hash",
        ".gnu.hash",
        ".dynsym",
        ".dynstr",
        ".gnu.version",
        ".gnu.version_d",
        ".gnu.version_r",
    ] {
        plain(&mut s, name);
    }
    // Relocation sections are not input sections of a `-r` link; the
    // statements are GNU ld's, and match nothing.
    let prefixes: &[&str] = match arch {
        Arch::I386 => &[".rel"],
        _ if arm => &[".rel", ".rela"],
        _ => &[".rela"],
    };
    let mut relocated = vec![
        "init",
        "text",
        "fini",
        "rodata",
        "data.rel.ro",
        "data",
        "tdata",
        "tbss",
        "ctors",
        "dtors",
        "got",
    ];
    if x86 {
        relocated.push("tls");
    }
    relocated.push("bss");
    if large {
        relocated.extend(["ldata", "lbss", "lrodata"]);
    }
    relocated.push(if arm { "iplt" } else { "ifunc" });
    relocated.push("plt");
    for name in relocated {
        for prefix in prefixes {
            plain(&mut s, &format!("{prefix}.{name}"));
        }
    }
    if x86 {
        s.push_str(".relr.dyn : { *(.relr.dyn) }\n");
    }
    s.push_str(".init 0 : { KEEP (*(SORT_NONE(.init))) }\n");
    plain(&mut s, ".plt");
    if arm {
        plain(&mut s, ".iplt");
        s.push_str(".gnu.sgstubs : { *(.gnu.sgstubs*) }\n");
    } else {
        plain(&mut s, ".plt.got");
        plain(&mut s, ".plt.sec");
    }
    s.push_str(
        ".text 0 : { *(.text .stub) *(.gnu.warning) }\n\
         .fini 0 : { KEEP (*(SORT_NONE(.fini))) }\n",
    );
    plain(&mut s, ".rodata");
    plain(&mut s, ".rodata1");
    if arm {
        plain(&mut s, ".ARM.extab");
        plain(&mut s, ".ARM.exidx");
    }
    s.push_str(
        ".eh_frame_hdr 0 : { *(.eh_frame_hdr) }
.eh_frame 0 : ONLY_IF_RO { KEEP (*(.eh_frame)) }
.sframe 0 : ONLY_IF_RO { KEEP (*(.sframe)) }
.gcc_except_table 0 : ONLY_IF_RO { *(.gcc_except_table) }
.gnu_extab 0 : ONLY_IF_RO { *(.gnu_extab*) }
.exception_ranges 0 : ONLY_IF_RO { *(.exception_ranges) }
.eh_frame 0 : ONLY_IF_RW { KEEP (*(.eh_frame)) }
.sframe 0 : ONLY_IF_RW { KEEP (*(.sframe)) }
.gnu_extab 0 : ONLY_IF_RW { *(.gnu_extab) }
.gcc_except_table 0 : ONLY_IF_RW { *(.gcc_except_table) }
.exception_ranges 0 : ONLY_IF_RW { *(.exception_ranges) }
",
    );
    plain(&mut s, ".tdata");
    plain(&mut s, ".tbss");
    keep(&mut s, ".jcr");
    plain(&mut s, ".dynamic");
    plain(&mut s, ".got");
    if x86 {
        plain(&mut s, ".got.plt");
    }
    plain(&mut s, ".data");
    plain(&mut s, ".data1");
    if embedded {
        plain(&mut s, ".persistent");
    }
    plain(&mut s, ".bss");
    if embedded {
        s.push_str(".noinit 0 (NOLOAD) : { *(.noinit) }\n");
        plain(&mut s, ".stack");
    }
    if large {
        plain(&mut s, ".lbss");
        plain(&mut s, ".lrodata");
        plain(&mut s, ".ldata");
    }
    for name in [
        ".stab",
        ".stabstr",
        ".stab.excl",
        ".stab.exclstr",
        ".stab.index",
        ".stab.indexstr",
    ] {
        plain(&mut s, name);
    }
    s.push_str(
        ".comment 0 (INFO) : { *(.comment) }\n\
         .gnu.build.attributes : { *(.gnu.build.attributes) }\n",
    );
    if arm {
        s.push_str(".note.GNU-stack : { *(.note.GNU-stack) }\n");
    }
    for name in [
        ".debug",
        ".line",
        ".debug_srcinfo",
        ".debug_sfnames",
        ".debug_aranges",
        ".debug_pubnames",
        ".debug_info",
        ".debug_abbrev",
        ".debug_line",
        ".debug_frame",
        ".debug_str",
        ".debug_loc",
        ".debug_macinfo",
        ".debug_weaknames",
        ".debug_funcnames",
        ".debug_typenames",
        ".debug_varnames",
        ".debug_pubtypes",
        ".debug_ranges",
        ".debug_addr",
        ".debug_line_str",
        ".debug_loclists",
        ".debug_macro",
        ".debug_names",
        ".debug_rnglists",
        ".debug_str_offsets",
        ".debug_sup",
    ] {
        plain(&mut s, name);
    }
    if arm {
        s.push_str(".ARM.attributes 0 : { KEEP (*(.ARM.attributes)) KEEP (*(.gnu.attributes)) }\n");
        keep(&mut s, ".note.gnu.arm.ident");
    } else {
        keep(&mut s, ".gnu.attributes");
    }
    s.push_str("}\n");
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::{NoIncludes, parse_script};
    use std::path::Path;

    #[test]
    fn every_variant_parses() {
        for kind in [OutputKind::Executable, OutputKind::Pie, OutputKind::Shared] {
            for magic in [MagicMode::Normal, MagicMode::Nmagic, MagicMode::Omagic] {
                for now in [false, true] {
                    let mut options = LinkOptions::new();
                    options.kind = kind;
                    options.magic = magic;
                    options.bind_now = now;
                    let text = default_script(&options);
                    parse_script(text.as_bytes(), Path::new("default"), &mut NoIncludes)
                        .unwrap_or_else(|e| panic!("{e}\n{text}"));
                }
            }
        }
    }

    /// The output section names of a script, in order.
    fn statement_names(text: &str) -> Vec<String> {
        text.lines()
            .map(str::trim_start)
            .filter(|line| line.starts_with('.'))
            .filter_map(|line| line.split([' ', '\t']).next())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn relocatable_scripts_parse() {
        use Arch::*;
        for arch in [X86_64, I386, X32, Arm, ArmBe] {
            for embedded in [false, true] {
                let text = relocatable_script(arch, embedded).expect("a script");
                parse_script(text.as_bytes(), Path::new("default"), &mut NoIncludes)
                    .unwrap_or_else(|e| panic!("{e}\n{text}"));
            }
        }
        for arch in [
            AArch64,
            RiscV64,
            RiscV32,
            LoongArch64,
            Ppc64,
            Ppc64Be,
            S390x,
            M68k,
        ] {
            assert_eq!(relocatable_script(arch, false), None);
        }
        // The x86-64 order, which the other scripts vary.
        let names = statement_names(&relocatable_script(X86_64, false).unwrap());
        assert_eq!(names.len(), 95);
        let at = |name: &str| names.iter().position(|n| n == name).expect(name);
        assert!(at(".text") < at(".rodata") && at(".rodata") < at(".eh_frame"));
        assert!(at(".got.plt") < at(".data") && at(".bss") < at(".lbss"));
        // i386 has no large-model sections; Arm has its exception tables
        // after `.rodata1` and its attributes last.
        let names = statement_names(&relocatable_script(I386, false).unwrap());
        assert_eq!(names.len(), 89);
        assert!(!names.iter().any(|n| n == ".lbss" || n == ".rela.text"));
        let names = statement_names(&relocatable_script(Arm, true).unwrap());
        assert_eq!(names.len(), 107);
        let at = |name: &str| names.iter().position(|n| n == name).expect(name);
        assert_eq!(at(".ARM.extab"), at(".rodata1") + 1);
        assert_eq!(at(".ARM.exidx"), at(".rodata1") + 2);
        assert_eq!(at(".ARM.attributes"), names.len() - 2);
        assert_eq!(
            statement_names(&relocatable_script(Arm, false).unwrap()).len(),
            104
        );
    }
}
