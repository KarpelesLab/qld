# CLAUDE.md

qld is a GNU ld/gold/lld/mold-compatible linker in pure Rust, planned as a
parallel linker that also works as a library crate. It targets ELF, PE/COFF,
Mach-O (including fat binaries) and raw binary output.

## Read first

- `ROADMAP.md`: what is still to do (finished work is not listed there)
- `docs/architecture.md`: pipeline, module layout, data model
- `docs/workstreams.md`: who owns which directory, and the rules for working
  in parallel — read your workstream's section before touching code
- `docs/development.md`: MSRV, dependency, `unsafe` and coding rules

## Hard constraints

- **One crate.** qld is a single crate (one lib + one bin) with a module per
  pipeline stage. Do not split it into a workspace.
- **Rust 1.95 MSRV, edition 2024.** Do not use APIs stabilized after 1.95.
  Verify with `cargo +1.95 check --all-targets --all-features` (the `1.95`
  toolchain is installed locally).
- **Pure Rust.** No C build steps or `-sys` crates. The only FFI is
  `dlopen` of LTO plugins, in `src/plugin/` behind the `plugin` feature.
- **No libc.** System calls qld makes itself go through the `oscall` crate,
  not `libc`, `memmap2`, `rustix` or `nix`. Gate Unix code on
  `any(unix, target_os = "fullrust")`: the Linux release binaries are
  fullrust builds, where `cfg(unix)` is false.
- **Frozen shared files.** `Cargo.toml`, `src/lib.rs`, `src/main.rs`,
  `src/error.rs`, `src/diag.rs`, `src/ids.rs`, `src/target.rs` change only by
  agreement, because parallel work depends on them.
- **Never panic on malformed input.** Use checked offsets and arithmetic, and
  return errors.
- **Deterministic output** regardless of thread count or scheduling.
- **No `object` crate on hot paths.** Parsing is in-house and zero-copy;
  `object`/`gimli` are allowed as test oracles only.
- Keep `docs/` in sync with code changes. **Delete an item from `ROADMAP.md`
  when it is done** (do not tick it or mark it done), and delete the file
  itself once nothing is left. Intentional
  differences from GNU ld go into `docs/compatibility.md`.
