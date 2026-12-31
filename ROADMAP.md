# Roadmap

What is still to do. An item is **deleted from this file when it is done**
(what qld does is described in `docs/`, and differences from GNU ld in
[compatibility.md](docs/compatibility.md)); when nothing is left, this file
is deleted too.

Done and no longer listed: M0 (foundations), M1 (static ELF on x86-64), M2
(dynamic ELF on x86-64), M3 (linker scripts, raw binary, embedded), M6 (LTO),
M7 (PE/COFF, MinGW flavor) and M8 (Mach-O, ld64 flavor), and the finished
parts of M4, M5 and M9.

---

## M4: More ELF architectures

**Exit criteria:** For each architecture, the fixture suite passes under
`qemu-user`, and a Debian or Alpine userland package set builds with qld as
its linker. The package set builds on x86-64, AArch64, Arm, PowerPC64 LE,
RISC-V 64 and s390x ([testing.md](docs/testing.md#a-distributions-packages)).
Big-endian PowerPC64, LoongArch64, 32-bit PowerPC and m68k are missing; they
need Debian ports or Alpine, which `tests/projects/debian.sh` cannot set up.

## M5: Performance

- Benchmark suite: chromium, gold, `librustc_driver` and per-commit
  publishing are missing ([bench.md](tests/projects/bench.md)).
- Thread scaling: qld stops scaling at 12–16 threads. Not met against mold
  at 8 threads or on one thread; wild leads on every large link. What is
  left, in order: page faults, the write at its backing's floor, the
  instructions of parsing an object and of `--gc-sections`.
- Decide whether the binary's allocator (`QLD_ALLOC=qld`,
  `src/bin_alloc.rs`) becomes the default: its peak RSS is below glibc's at
  8 and 16 threads and within 1 % of it, on either side, on one thread.
- The allocator, the 64-byte `InputSection` and the shorter relocation
  loops were measured on synthetic links only: run the benchmark suite
  again.

**Exit criteria:** On the benchmark suite, qld's wall-clock time is at or
below mold's and wild's on x86-64, on both 8-core and 64-core machines, with
peak RSS no higher than lld's. Output is identical across 1, 2 and N threads
for every benchmark.

## M9: Library API stabilization and 1.0

- **Exit criteria:** every milestone's exit criteria still pass, and the API
  has had no breaking changes for one release cycle.

---

## Later / under consideration

These are not scheduled. Each needs a concrete use case before it moves up.

- MSVC `link.exe` / `lld-link` flavor with CodeView and PDB output
- WebAssembly (`wasm-ld` flavor)
- Incremental relinking (reusing layout from a previous link)
- Profile-guided function layout from perf/`propeller` data
- Mach-O chained-fixup-aware ICF
- More `-m` emulations in `target.rs` (FreeBSD, MIPS, PowerPC32, …)

## Non-goals

- Being a runtime dynamic loader (`ld.so`/`dyld`); qld is a build-time linker
- Byte-identical output to GNU ld. qld aims for compatible *behavior*, and every
  intentional difference is documented in [compatibility.md](docs/compatibility.md).
- Legacy formats GNU ld supports through BFD (a.out, XCOFF, ECOFF, SOM, …)
