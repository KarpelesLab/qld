# Development guide

## Toolchain

- **MSRV: Rust 1.95**, **edition 2024**, set in `Cargo.toml`.
- Do not use language or standard library features stabilized after 1.95.
  Check with `cargo +1.95 check --all-targets --all-features`.
- Edition 2024 features that 1.95 supports and that we use freely: let chains
  (`if let Some(x) = a && cond`), `unsafe extern` blocks, and the new RPIT
  lifetime capture rules.
- Dependencies must also build on 1.95. CI checks this with a
  `Cargo.lock` resolved for MSRV (`resolver = "3"`, MSRV-aware resolution).

## Common commands

```sh
cargo build --release                        # release build of qld
cargo test --all-features                    # unit + integration tests
cargo +1.95 check --all-targets --all-features   # MSRV check
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all --check
cargo test --locked --test corrupt           # seeded parser and linker corruption tests
```

qld is a **single crate**: one library, one binary, modules per pipeline stage.
See [architecture.md](architecture.md#module-layout) for the layout and
[workstreams.md](workstreams.md) for who owns which directory.

## Dependency policy

- **Pure Rust only.** No `build.rs` that compiles C, and no `-sys` crates.
  The `plugin` module's `dlopen` of compiler-provided LTO plugins is the one
  exception, and it is behind the `plugin` feature.
- Keep the dependency set small. Every new dependency needs a reason in the PR.
  Current dependencies:
  - `rayon` (parallelism)
  - `oscall` (file mapping, by direct system calls: no libc on Linux)
  - `hashbrown` + `foldhash` (hash tables)
  Algorithms qld needs are implemented in-crate rather than pulled in as
  dependencies: MD5, SHA-1 and xxHash64 (`output::hash`), and zlib/DEFLATE and
  Zstandard codecs (`debug::compress`). The codecs sit behind one `Codec` enum,
  so swapping in a crate later is a local change. Measured against the system
  libraries: inflate and deflate match or beat zlib; the zstd decoder is about
  2.5x slower than libzstd.
- **Object parsing is written in-house**, not taken from the `object` crate. The
  hot paths need zero-copy, monomorphized, parallel-friendly access that fits
  qld's ID-based data model. `object`, `gimli` and similar crates may still be
  used as **dev-dependencies**, as independent oracles for checking our
  output in tests.
- Licenses must be compatible with MIT: MIT, Apache-2.0, BSD, Zlib, Unicode.
  This is enforced by `cargo deny`.

## `unsafe` policy

- The crate sets `#![deny(unsafe_code)]`. Only `src/input/` (mapping),
  `src/output/` (mapping) and `src/plugin/` (FFI: the private `dl`, `host`
  and `liblto` modules) may lift it, module by module, with a comment saying why. The
  plugin host declares `dlopen`/`dlsym`/`dlerror` itself rather than
  depending on `libloading` or `libc`.
- `src/bin_alloc.rs`, the binary's global allocator (a module of
  `src/main.rs`, not of the library), is the only `unsafe` outside those
  three modules: implementing `GlobalAlloc` is `unsafe` by nature, and it
  reserves and commits memory through `oscall::mem`. The library keeps
  none of it, because `qld::link` runs in a caller's process, with the
  caller's allocator.
- Every `unsafe` block has a `// SAFETY:` comment stating the invariant.
- Typed views over input bytes use `from_le_bytes`/`from_be_bytes` on slices,
  or `#[repr(C)]` structs with alignment-1 integer wrappers. Never cast a
  pointer to a possibly misaligned location.
- Mapped input files are treated as immutable. The risk that another process
  modifies them during a link is accepted, as every mmap-based linker accepts
  it, and documented.

## Coding rules

- **Input is untrusted.** Parsing code never panics on malformed input: no
  `unwrap`, no unchecked indexing, no arithmetic that can overflow on offsets
  or sizes. Use checked arithmetic and return `Error::Malformed { file, offset, what }`
  (or `Error::Script` for linker scripts, which carry a line and column).
  Modules that parse untrusted bytes (`input`, `elf/read`, `script`, and
  the future COFF and Mach-O readers) put
  `#![deny(clippy::arithmetic_side_effects)]` at the top of their module, so
  every unchecked `+` is a compile error there. Other modules may opt in
  too (the output writer does, for layout offsets); intentionally wrapping
  math such as hash functions uses `wrapping_*` explicitly. Randomized
  truncation and corruption tests check that nothing panics.
- **Determinism.** No `HashMap` iteration order in outputs, no
  dependence on the order parallel tasks finish, and no timestamps unless an
  option asks for them. If you collect results in parallel, sort them by input
  position before using them.
- **IDs over references** for cross-entity links (see
  [architecture.md](architecture.md#design-principles)).
- **Hot-path allocation.** No per-symbol or per-relocation heap allocation in
  parallel stages. Preallocate from counts gathered in an earlier pass.
- **Byte strings.** Symbol and section names are `&[u8]`. Convert them to
  strings only for display (`String::from_utf8_lossy` or a demangler).
- **Documentation.** Every `pub` item has rustdoc (`missing_docs` is a
  warning), and every module has a module-level comment saying what it owns.
  A change to the pipeline updates `docs/architecture.md` in the same PR.

## Commit and PR conventions

- Keep commits focused, with a message in the imperative mood (`elf: add GOTPCRELX relaxation`),
  prefixed with the module or area.
- Tests come with the change: a fixture for any new behavior, and a regression
  fixture for any bug fix.
- A PR that intentionally diverges from GNU ld behavior updates the list of
  differences in [compatibility.md](compatibility.md).
- A PR that finishes a roadmap item deletes it from [ROADMAP.md](../ROADMAP.md).
