# Linux kernel

The M3 exit criterion: a Linux kernel linked by qld whose layout matches GNU
ld's and which boots.

- **Kernel version:** 7.2.5, from
  `https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.2.5.tar.xz`
  (override with `KERNEL_VERSION=`)
- **Configuration:** plain `make O=$build defconfig` (x86_64 defconfig; that
  implies `CONFIG_RELOCATABLE`, `CONFIG_RANDOMIZE_BASE`, `CONFIG_KALLSYMS`,
  `CONFIG_MODULES`, `CONFIG_WERROR`, `CONFIG_X86_KERNEL_IBT`,
  `CONFIG_DEBUG_INFO_NONE`), no local modifications
- **Script:** `tests/projects/kernel.sh QLD SCRATCH`
- **Compiler:** the host gcc (15.3.0 here); only the linker is replaced
- **Time:** configure 11 s, build 54 s (64 cores, warm ccache; a few
  minutes cold), comparison 1 s, boot 3 s

## Why the kernel

`arch/x86/kernel/vmlinux.lds` is the most demanding linker script in common
use: explicit `SECTIONS` with addresses and `. = ALIGN()` arithmetic,
`ASSERT`s on section sizes and alignment, `PROVIDE`d symbols (including the
`__pi_*` aliases), sorted and `KEEP`t tables (`__ksymtab*`, `__param`,
`.orc_unwind*`, `__bug_table`, `__ex_table`, `.altinstructions`),
`/DISCARD/` rules, `--orphan-handling=error` (so any orphan section qld
places differently is a hard error) and `--emit-relocs` (so every
relocation must survive with output addresses). The boot stub
(`arch/x86/boot/compressed/vmlinux.lds`) adds its own script, `-pie`,
`--no-dynamic-linker` and `-u efi_pe_entry`.

## The linker shim

`kernel.sh` builds with `LD=$SCRATCH/bin/ld-kernel`. The shim sends
`-v`, `-V` and `--version` to GNU ld because `scripts/ld-version.sh` parses
its version to gate features. All output links use qld by default.
The script records the calls in `$SCRATCH/build/kernel-links.log` and
forces a fresh link of the following outputs even on incremental builds.

| Output | Purpose |
| --- | --- |
| `vmlinux.o` | Relocatable link, checked by objtool |
| `.tmp_vmlinux1`, `.tmp_vmlinux2`, `vmlinux.unstripped` | Three kallsyms passes using `vmlinux.lds`, `--emit-relocs` and `--orphan-handling=error` |
| `arch/x86/boot/compressed/vmlinux` | Compressed boot stub, `-pie` |
| `vdso64.so.dbg`, `vdso32.so.dbg` | Shared objects for both ELF classes |
| `realmode.elf`, `setup.elf` | ELF32 boot images |

To compare with older linkers, set `KERNEL_QLD_R=0` to send relocatable
links to GNU ld or `KERNEL_QLD_32=0` to send ELF32 links there.
`JOBS` controls make parallelism.

A run with `KERNEL_VERSION=7.2 JOBS=8` and GCC 15.3 linked all nine
outputs with qld, passed objtool and booted to the initramfs marker in
QEMU. A replay with `qld -O2` and GNU ld 2.46.1 matched all 43 allocated
sections and 238,849 symbol addresses, with no binding differences in
`nm`.

A 7.2.5 rerun also used qld for all nine outputs, including the ELF32
and relocatable links. It booted in QEMU and matched GNU ld on all
43 allocated section addresses and sizes, all 238,897 symbol addresses
and all bindings. The original 7.2.5 run used GNU ld for ELF32 and `-r`.

## Layout comparison

Step 3 of the script replays the recorded `.tmp_vmlinux1` argv — the
vmlinux.lds link of `vmlinux.o`, `.vmlinux.export.o`,
`init/version-timestamp.o` and `.tmp_vmlinux0.kallsyms.o` — twice from the
same inputs, once with GNU ld and once with `qld -O2`, into
`$SCRATCH/build/kernel-compare`, and compares:

- **Allocated sections**: name, address and size of every section with the
  `A` flag (43 of them), sorted by name. They all match.
- **Every symbol**: `nm -n` reduced to address and name, compared as a whole
  file with `diff`. All **238 897** symbols have GNU ld's addresses.

`-O2` is passed to qld because GNU ld tail-merges `SHF_MERGE|SHF_STRINGS`
sections by default while qld only does it at `-O2`; without it `.rodata`
and everything after it are a few hundred bytes larger and every later
address shifts. That is a string-merge default, not a layout difference.

### Differences observed in the earlier 7.2.5 build

Both are symbol table details, not layout, and the script reports them
without failing:

- **17 `__pi_*` aliases** are `GLOBAL HIDDEN` in `vmlinux.o` and qld writes
  them to `.symtab` as `LOCAL HIDDEN` (`nm` prints `t`/`d` instead of
  `T`/`D`); GNU ld keeps the global binding. Addresses, sizes and types
  match. This is what the script's "nm lines differing in binding only: 17"
  line counts.
- **`.rela.*` section order**: with `--emit-relocs`, GNU ld puts each
  `.rela.foo` next to `foo` in the section header table, qld puts them all
  after the allocated sections. They are not allocated, so no address
  changes; `readelf -S` order and section indices differ. The kernel's
  `relocs` tool reads them by name and is unaffected — `vmlinux.relocs` and
  the resulting `bzImage` are correct.

## Boot

Step 4 boots `arch/x86/boot/bzImage` in QEMU with an initramfs holding one
statically linked program, which prints a marker with the running kernel's
release and version and powers off:

```
QLD KERNEL BOOT OK: 7.2.5 #4 SMP PREEMPT_DYNAMIC Mon Sep 14 22:49:37 JST 2026
```

The console log is kept in `$SCRATCH/build/kernel-boot/console.log`. It has
the same messages as a GNU-ld-linked build of the same tree (same defconfig,
`LD=ld.bfd`), including the same benign firmware and ACPI warnings. The step
is skipped when `qemu-system-x86_64`, `cpio` or a static libc is missing.

## Link time

The `.tmp_vmlinux1` link (90 MB of input objects, `--emit-relocs`, a 92 MB
output), best of three on a 64-core host: **qld 0.24 s, GNU ld 0.53 s**.

## Bugs found

Fixed during W19:

- Linker-script symbols at a section boundary (`_end`, `__bss_stop`,
  `VO__end`) were given the following section's index, so `objcopy`
  dropped them from `vmlinux.bin` and the boot stub failed to compile
  (`VO__end undeclared`). Fixed by `defined::linker_shndx` and GNU's
  `section_for_dot` rule.
- Thin archives (`vmlinux.a`) spell long-name offsets `/7388          /`;
  the archive reader rejected the trailing slash.
- Synthetic (linker-generated) sections were ordered after all objects
  instead of after the first object's sections, which shifted every
  address.
- `.bss` load addresses needed GNU's `lang_propagate_lma_regions`.

The 7.2 run also exposed a boot failure in the ELF32 setup image.
An orphan `.comment` inserted before the last alignment in `setup.ld`
changed `_end` from `0x59c0` to `0x20`. Orphan placement now looks past
`/DISCARD/` when associating dot assignments with the next output section.
`tests/script_link.rs` covers the reduced case.
