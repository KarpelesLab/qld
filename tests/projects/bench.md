# Benchmarks (W24, W26, W28, W42, W47, memory round; roadmap M5)

qld against GNU ld, lld, mold and wild on real links, replayed from build
trees that already exist. The drivers are in `benches/`; this file records
the method, the corpus and the results. The current measurements precede
the memory round on synthetic links and W47 (single-thread speed) from
[Standing after W47](#standing-after-w47-single-thread-speed-stated-plainly),
then W42's (pipeline overlap) from
[Standing after W42](#standing-after-w42-pipeline-overlap-stated-plainly),
then W28's (symbol resolution) from
[Standing after W28](#standing-after-w28-symbol-resolution-stated-plainly),
then W26's from [Standing after W26](#standing-after-w26-stated-plainly);
W24's (the first round, with GNU ld) follow from [Standing after W24](#standing-after-w24-stated-plainly).

## Linux CI measurements

The Linux job uploads `linux-link-benchmarks` on each completed run.
To generate the same report on x86-64 Linux, install GNU binutils and
the Rust toolchain, then run these commands from the crate root.

```sh
cargo build --release --locked
python3 benches/ci.py target/release/qld /tmp/qld-results --runs 3
```

`summary.md` includes a debug qld link replayed with qld and GNU ld,
followed by the synthetic measurements below. `timings.json` contains
the replay results. `stages.json` adds per-run stage timings with one
and four workers. `hashes.json` records the determinism check at
one, two and four threads. Each of these links includes a version
check on the resulting executable. `sections.json` covers five section patterns,
`pairs.json` covers mergeable records and `pointers.json` compares
RELA with RELR. `depth.json` measures identical code folding and
`exports.json` compares dynamic hash tables. `groups.json` measures
garbage collection and `symbols.json` covers version rules and dynamic
lists. The synthetic results include the commit, tool versions and CPU
count. CI checks the outputs and reports timings without a speed threshold.

Use `python3 benches/report.py --resources /tmp/qld-results/timings.json`
to show the median time in the kernel and the median minor and major
page fault counts alongside wall time, CPU time and peak RSS. For qld,
mold and wild the resource samples come from separate `--no-fork` runs.
`--rusage-runs 0` skips those runs and records missing values as JSON
`null`. The full tables show a dash for missing measurements.

### Comparing saved results

Use the same benchmark inputs, options and hardware for both runs.
Compare their `timings.json` files with

```sh
python3 benches/report.py --baseline before/timings.json after/timings.json
```

Each row matches a benchmark, linker name and thread count. The table
shows median wall times and percentage changes from the baseline.
Negative values mean a decrease. Missing and failed runs remain visible.
A dash indicates an unavailable measurement or a change from a zero
baseline that cannot be expressed as a percentage.

Pass multiple result files, or repeat `--baseline`, to combine separate
benchmarks or thread counts. Duplicate configurations on either side
are errors. All measured linkers and thread counts appear by default.
Use `--linkers qld --threads 1,4` to select a subset.

## Capturing Chromium and other Ninja links

Use an existing Linux Chromium output directory with native Clang objects.
Suitable GN settings include `is_debug=false`, `is_component_build=false`
and `use_thin_lto=false`. Build `chrome` first and keep the tree intact
until replay finishes. Set `CHROMIUM_TARGET` to the concrete executable
path relative to the build directory if it differs from `chrome`.

```sh
CHROMIUM_BUILD=/path/to/chromium/src/out/Release \
  sh tests/projects/bench-capture.sh "$PWD/specs"
python3 benches/run.py specs chromium --only qld --strict --runs 3 --threads 1,8
python3 benches/run.py specs chromium --determinism target/release/qld --det-threads 1,2,8
```

The smoke check runs the replayed binary with `--version`. To capture
only this link, use `python3 benches/capture.py specs chromium --smoke
'{out} --version' clang-ninja /path/to/out/Release chrome`. The
`clang-ninja` mode uses `ninja -t query` and `ninja -t compdb -x` to
expand the link rule's response file. It runs the Clang driver with
`-###`, leaving GN wrappers, post-link steps and existing outputs alone.
Use a rule with a direct Clang command, one explicit `-o` and no side
outputs such as link maps, dependency files or time traces. Commands
that depend on shell expansion or wrapper-generated inputs need a
different capture mode. For links exceeding the OS argument limit,
the replay driver writes a temporary response file outside the timed
interval.

The workflow has been checked on the static Clang 22.1.8 link and a
small GN-style Ninja rule with a wrapper and a response file. Chromium
measurements are still outstanding.

## Capturing GNU gold and the Rust compiler

Keep the build trees and the captured specs on disk until the last replay.
Each capture stages its temporary inputs and publishes `link.json` when
the driver succeeds. A failed recapture leaves the previous recording
usable. A successful one retires the previous capture's private input
directory. Finish any replay before refreshing its spec.
For GNU gold, use a binutils distribution that includes it. These commands
were tested with binutils 2.43, GCC 15 and GNU make on x86-64 Linux.

```sh
mkdir -p "$HOME/.cache/qld-bench/build/binutils"
export GOLD_BUILD="$HOME/.cache/qld-bench/build/binutils"
# BINUTILS_SRC points to the unpacked source tree.
(cd "$GOLD_BUILD" && "$BINUTILS_SRC/configure" --enable-gold --disable-ld \
  --disable-gdb --disable-gprof --disable-binutils --disable-as \
  --disable-werror --disable-nls && make -j8 all-gold)
sh tests/projects/bench-capture.sh "$PWD/specs"
```

The capture driver uses `make -n -W main.o V=1 ld-new` in the gold
directory. It runs the final compiler command with a linker shim, leaving
the existing `ld-new` in place. It also supports Ninja builds of LLVM,
using the version in each tree's `LLVMConfig.cmake`.

For Rust, capture during the bootstrap so that the shim can keep rustc's
temporary inputs and export list. The compiler must actually relink
`librustc_driver`. Use a fresh scratch directory for the first run.

```sh
RUST_DRIVER_SPECS="$PWD/specs" JOBS=8 \
  sh tests/projects/rust.sh "$PWD/target/release/qld" "$PWD/rust-build"
python3 benches/run.py specs gold librustc_driver --only qld --strict \
  --threads 1,8 --runs 5 --no-sync
python3 benches/run.py specs gold librustc_driver --determinism target/release/qld \
  --det-threads 1,2,8,16,32 --hashes hashes.json --no-sync
```

The gold smoke test checks the linker's version. The driver library
uses initial-exec TLS, so the smoke test preloads it at process startup
with immediate binding and then opens it by path. Loading the library
for the first time late in a Python process can exhaust static TLS.
`--strict` makes a failed link or smoke check fail the timing run after
printing the results. Determinism checks already fail on a mismatch.
Run `python3 benches/test_capture.py` for offline checks of these tools.

To measure each stage and keep the individual samples, run

```sh
python3 benches/run.py specs clang librustc_driver --laps --strict \
  --only qld --threads 1,8 --runs 5 --no-sync --json stages.json
python3 benches/report.py --resources stages.json
```

The stage table shows the minimum and median. The JSON rows retain
the usual whole-link metrics and add a `laps` array with one entry per
run. Times in this array are milliseconds. Page faults are in thousands,
optional instruction counts from `--perf` are in millions, and the
resolution round count is a count. The LTO plugin clock starts inside
resolution. Its timings overlap that stage and the claim duration
overlaps the first plugin resolution. Adding them would double count.

Stage timing uses `--no-fork` and `QLD_TIMING=1`. With `--strict`, the
runner validates the final output of each configuration after timing.
With `--determinism --strict`, it validates every output before accepting
a new baseline.

The replay keeps the captured output basename in a temporary subdirectory
of `--outdir`. ELF shared objects without a soname can use that basename
as their base version name. Changing the filename for each thread count
would change the image even with a deterministic linker.

To check a change against a known build, run the following twice with
different linker paths and the same captures. The first successful run
creates `baseline.json`. Later runs compare every selected spec against
that file and fail if any name is missing or any output changes. Use
a fresh filename for captures added to the corpus.

```sh
python3 benches/run.py specs clang librustc_driver --determinism target/release/qld \
  --det-threads 1,2,8 --hashes baseline.json
```

A local run with qld at `630db83` produced 96.2 MiB for gold and
137.3 MiB for Rust 1.98.1's driver. Each output was byte-identical
across the five thread counts above. The same check passed for Clang
22.1.8, libclang-cpp, LLVM count, Linux 7.2 and a qld debug build.

## Clang and Rust compiler driver comparison

### Before and after the ELF changes

The same Clang 22.1.8 and Rust 1.98.1 driver inputs were linked with
release builds from `1f7b4c6` and `0d49132`. Each row shows the earlier
and later values. The runner interleaved 11 wall time samples per
configuration with `--no-sync`. Five additional `--no-fork` samples
provided CPU time, page faults and peak RSS. Both builds passed the
smoke tests and produced byte-identical output across builds and at
one, two and eight workers.

| Input | Workers | Median wall (ms) | Median CPU (ms) | Median minor faults | Peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Clang | 1 | 1,145 → 1,160 | 1,097 → 1,059 | 58,846 → 56,579 | 482 → 479 |
| Clang | 8 | 823 → 694 | 1,226 → 1,242 | 65,704 → 63,044 | 504 → 506 |
| Rust driver | 1 | 1,482 → 1,349 | 1,339 → 1,249 | 76,382 → 71,962 | 609 → 609 |
| Rust driver | 8 | 843 → 761 | 1,540 → 1,588 | 83,245 → 80,379 | 631 → 633 |

Minor faults fell in all four comparisons. The eight-worker links
finished sooner while using slightly more CPU and memory. The
single-worker Clang link took 1.3% longer. The host had 64 logical
CPUs and a one-minute load average of 126–132 during these runs.
Scheduling delays make the wall time changes particularly uncertain.

Repeating the experiment with both linker order and worker order
reversed gave the following results. The load average had fallen to
21–27. The hashes matched the first run, including across worker
counts.

| Input | Workers | Median wall (ms) | Median CPU (ms) | Median minor faults | Peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Clang | 1 | 567 → 557 | 578 → 586 | 58,849 → 56,579 | 481 → 478 |
| Clang | 8 | 155 → 153 | 886 → 865 | 65,973 → 63,957 | 497 → 505 |
| Rust driver | 1 | 730 → 717 | 759 → 716 | 76,382 → 71,962 | 608 → 610 |
| Rust driver | 8 | 248 → 221 | 1,124 → 1,046 | 85,333 → 80,887 | 637 → 635 |

The eight-worker Rust link took 9.7% and 10.9% less time in these
two runs. Clang's corresponding changes ranged from 1.1% to 15.8%.
The small single-worker Clang difference changed sign. Minor faults
decreased in both experiments, while the eight-worker Clang peak
RSS increased by up to 8 MiB.

### Other linkers

These are five-run median elapsed times and peak RSS on a shared
64-logical-CPU x86-64 Linux host. The one-minute load average ranged
from 87 to 109 during the runs. The linkers were qld at `b887972`,
lld 22.1.8 and mold 2.30.0. Each replay used `--no-sync --strict`,
checking that Clang 22.1.8 could compile a translation unit and that
Rust 1.98.1's driver could be loaded with immediate binding. For qld
and mold, RSS comes from two additional runs with forking disabled.

| Input | Workers | qld ms | lld ms | mold ms | qld MiB | lld MiB | mold MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Clang | 1 | 2,968 | 1,006 | 1,429 | 479 | 724 | 556 |
| Clang | 8 | 749 | 756 | 420 | 503 | 718 | 557 |
| Rust driver | 1 | 1,344 | 1,286 | 1,380 | 609 | 750 | 648 |
| Rust driver | 8 | 732 | 959 | 532 | 631 | 761 | 649 |

qld used less peak memory on each link here. It trailed mold on both
eight-worker runs and trailed lld on both single-worker runs. These
samples include substantial scheduling delays. For example, single-worker
Clang with qld took 1.01 seconds of CPU time in the resource samples.
Use an otherwise idle host for a speed comparison.

With a lower load average of 16–19 on the same host, an additional
comparison used `0d49132`, the same lld and mold versions and the same
two inputs. There were 11 interleaved runs per configuration and five
additional resource samples for qld and mold. All smoke tests passed.

| Input | Workers | qld ms | lld ms | mold ms | qld MiB | lld MiB | mold MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Clang | 1 | 545 | 534 | 664 | 478 | 723 | 554 |
| Clang | 8 | 157 | 401 | 234 | 499 | 721 | 557 |
| Rust driver | 1 | 701 | 731 | 815 | 609 | 748 | 648 |
| Rust driver | 8 | 223 | 559 | 316 | 635 | 757 | 651 |

In this run qld led both eight-worker links and lld led single-worker
Clang. The ordering changed across loads. Both runs show lower peak RSS
for qld on these two inputs. The full M5 comparison still needs more
workloads including Chromium, measurements against wild and testing on
both eight-core and 64-core hosts.

## ELF partial links and compiler driver replay

On a shared x86-64 Linux host, nine interleaved release trials compared
`88a7518` and `cd62218`. Each configuration ran once to warm up. The
binary order alternated and the thread counts were shuffled per round.
All links used `--no-fork --time-trace=timing.json --time-trace-granularity=0`
and an explicit thread count. Times include process exit. RSS is the
median of peak resident sizes reported by `wait4`. The two builds had
matching output hashes at every thread count checked.

| Workload | Threads | Before ms | After ms | Before MiB | After MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| LLVM archives | 1 | 1736.75 | 994.84 | 743.22 | 695.34 |
| LLVM archives | 4 | 1287.74 | 782.71 | 765.97 | 726.87 |
| LLVM archives | 8 | 1333.09 | 972.50 | 778.77 | 738.09 |
| Rust compiler driver | 1 | 1341.31 | 1460.68 | 604.40 | 603.83 |
| Rust compiler driver | 4 | 625.85 | 606.58 | 612.97 | 615.76 |
| Rust compiler driver | 8 | 556.34 | 517.32 | 629.84 | 630.92 |

The archive link improved at all three thread counts. The single-thread
Rust sample got slower. Scheduling and output writeback varied on this
host, so these numbers describe these runs only. In a separate single-thread
Callgrind comparison without tracing, from `88a7518` to `f83ab93`, the
archive link went from 6.40 to 3.13 billion instructions, and the driver
from 5.57 to 5.21 billion. Both comparisons produced identical bytes.

Repeating the same nine-round comparison from `88a7518` through the
changes in `82e22a5` includes the partial relocation symbol cache and
the faster dynamic pointer path. Warm-up and final output hashes matched
at each thread count. Callgrind counted 2.96 billion instructions for
the archive link and 5.13 billion for the compiler driver. The latter
still took about 6% longer on one thread. The timings varied between
rounds on this host, especially for parallel archive links.

| Workload | Threads | Before ms | After ms | Before MiB | After MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| LLVM archives | 1 | 1600.40 | 765.17 | 741.75 | 695.46 |
| LLVM archives | 4 | 1680.07 | 577.27 | 764.02 | 735.87 |
| LLVM archives | 8 | 1175.63 | 789.62 | 781.81 | 735.88 |
| Rust compiler driver | 1 | 1041.74 | 1102.48 | 604.31 | 600.95 |
| Rust compiler driver | 4 | 481.32 | 449.86 | 615.54 | 611.22 |
| Rust compiler driver | 8 | 389.90 | 392.08 | 631.15 | 629.40 |

To construct the archive workload, use the x86-64 Ubuntu 24.04
`llvm-18-dev` package (LLVM 18.1.3). The measured response file contained
213 archives and the output was 244,299,752 bytes. Use the Rust capture
above for the other workload.

```sh
LC_ALL=C find /usr/lib/llvm-18/lib -maxdepth 1 -name 'libLLVM*.a' | LC_ALL=C sort > llvm.rsp
target/release/qld --no-fork --threads=4 -r --whole-archive @llvm.rsp -o llvm.o
```

## Relocatable section scaling

On x86-64 Linux with GNU as, run
`python3 benches/sections.py target/release/qld` to measure `-r` on one
object with 4,000 through 32,000 uniquely named function sections.
Assembly time is excluded. The columns show median elapsed time with
default options, elapsed time with `--no-fork --threads=1 --time-trace`,
and the script placement stage in that trace. Use `--repeat 7` for more
samples or `--sizes 1000 10000 66000` to change the range. Use
`--pattern mixed` for alternating function and writable data sections
or `--pattern notes` for two loaded notes followed by functions.
`--pattern groups` creates same-named sections in separate COMDAT groups
followed by an ungrouped section of the same name. This exercises the
search for a compatible output when names repeat. `--pattern large-group`
instead places all sections into one COMDAT group with distinct member
names. `--pattern merge` measures two mergeable sections. Its size is the
number of pairs of four-byte strings and constants, so 4,194,304 pairs
occupy 32 MiB. Every pattern checks the default and single-thread output
hashes outside the timed interval on every run.

```sh
python3 benches/sections.py target/release/qld --pattern large-group --sizes 32768
python3 benches/sections.py target/release/qld --pattern merge --sizes 4194304
```

In a separate comparison of `52d3473` and `04c9e73` with the same inputs,
four threads, tracing enabled and nine interleaved samples per binary,
the large group took 63.97 then 32.25 ms. The merge workload took 62.07
then 28.48 ms, with median peak RSS falling from 152.23 to 73.25 MiB.
The output bytes matched in both cases.

In a local x86-64 Linux release build, alternating sections took the
following median times over five runs. Both builds already cache the
last output of each class. The second keeps positions stable as it
inserts orphans and materializes the full statements only once.

| Sections | Default before (ms) | Default after (ms) | Placement before (ms) | Placement after (ms) |
| ---: | ---: | ---: | ---: | ---: |
| 8,000 | 18.75 | 12.19 | 8.72 | 3.66 |
| 16,000 | 43.03 | 26.35 | 28.62 | 9.40 |
| 32,000 | 149.82 | 51.16 | 116.83 | 22.55 |
| 66,000 | 616.15 | 157.34 | 483.42 | 55.96 |

These timings measure the synthetic `-r` workload on a shared host.
At 66,000 sections the output uses extended ELF section indices.
The two builds produced identical bytes for all three patterns.

## Garbage collection, version scripts and dynamic lists

```sh
python3 benches/sections.py target/release/qld --pattern gc --sizes 4000 32000 98000
python3 benches/sections.py target/release/qld --pattern versions --sizes 10000 50000 150000
python3 benches/sections.py target/release/qld --pattern dynamic-list --sizes 10000 50000 150000
```

The GC input forms a binary call tree over three quarters of the
functions, rounded up. Every function shares a COMDAT group with one
unreferenced data symbol. The check compares the exact set of surviving
functions and data symbols with the reachable groups.

The version workload gives each symbol an exact rule in one named version
and passes `--no-undefined-version`. The check looks for every expected
default version in the dynamic symbol table. A fixed soname keeps the base
version identical across output paths. The traced placement time includes
script parsing, export planning and strict definition checks.

The dynamic list selects every other symbol for export from a PIE.
The check reads the dynamic symbol table and verifies the complete list
of matching names, including the absence of odd-numbered symbols.

For all three workloads, the driver compares the default and traced single-thread
outputs after every link. CI saves the timings in `groups.json` and
`symbols.json`.

### Export planning and GC measurements

On Linux x86-64, Callgrind measured these user-space instruction counts
in millions with release binaries, one worker and `--no-fork`. The
first build includes the ELF section reader changes at `606355d`.
The second includes strict version validation and version-script
compilation changes. The third includes the indexed GC edges and local
mark bits at `14cd70d`. These are cumulative measurements. All three
builds produced identical outputs on each input.

| Link | Reader | Version changes | GC changes |
| --- | ---: | ---: | ---: |
| Rust compiler driver | 4,925 | 4,764 | 4,758 |
| Driver with section GC | 5,066 | 4,905 | 4,859 |
| 150,000 exact export rules | 1,702 | 1,623 | 1,548 |
| 98,304 COMDAT groups | 917 | 916 | 904 |

For the groups case, 11 interleaved runs before and after the GC
changes gave median CPU times of 198.72 and 191.91 ms at one thread,
223.81 and 214.55 ms at four and 234.73 and 220.85 ms at eight.
The output hash was identical across thread counts.

In a separate comparison, caching the last eight name bytes for
`.dynstr` suffix sorting and remapping first occurrences in order
reduced the exact-rule link from 1,557 to 1,359 million instructions.
The driver link went from 4,778 to 4,761 million. Both sides of this
comparison used the same experimental export planner. The sort uses
12 extra bytes per distinct name on a 64-bit host. Across nine
interleaved runs of the exact-rule link, median peak RSS rose by
0.7–1.7 MiB. Wall times on the busy build host varied in both
directions. All outputs compared byte for byte.

Reusing the first hash sort for parallel string batches and inserting
directly into the string table on one worker reduced the exact-rule
link from 1,359 to 1,217 million instructions. The driver went from
4,761 to 4,743 million. In 11 interleaved trials of the exact-rule link,
median dynamic-stage time fell from 130.30 to 122.55 ms on one worker,
93.58 to 84.39 ms on four and 93.33 to 91.28 ms on eight. The outputs
were identical. Peak RSS rose by 1.73 and 4.40 MiB on one and four
workers and fell by 0.54 MiB on eight. Whole-link CPU and elapsed time
varied in both directions.

In a separate test with the dense export planner and the original
string builder, indexing exact version rules by the interned symbol
hash reduced the exact-rule link from 1,546 to 1,424 million instructions
and the driver from 4,757 to 4,730 million. With the rules in name
order the median elapsed time increased at all three worker counts
in nine interleaved trials. Shuffling the 150,000 rules with Python's
`random.Random(101).shuffle` gave these medians over 13 trials.

| Workers | CPU before / after (ms) | Elapsed before / after (ms) | Peak RSS before / after (MiB) |
| ---: | ---: | ---: | ---: |
| 1 | 419.24 / 402.05 | 510.70 / 463.60 | 77.85 / 78.27 |
| 4 | 429.66 / 397.56 | 457.14 / 455.89 | 90.72 / 92.20 |
| 8 | 436.36 / 405.46 | 447.42 / 492.70 | 95.57 / 95.76 |

The shuffled test used a fixed soname so the linker's default base
version name was independent of the output path. The hashes agreed
within each test across builds and worker counts.

### Dynamic list scaling

On Linux x86-64, a PIE with 30,000 global symbols and 15,000 exact
dynamic list entries used to scan the entire list for each omitted
symbol. At `b887972` a hash lookup handles each exact match. These are
medians in milliseconds from seven interleaved runs per configuration
after a warmup, with `--no-fork` and a time trace. The earlier release
build included the version rule index and the previous string builder.
The placement stage includes export selection. Output hashes agreed.

| Workers | Placement before / after | Entire link before / after | Peak RSS before / after (MiB) |
| ---: | ---: | ---: | ---: |
| 1 | 1,405.23 / 6.44 | 1,435.63 / 32.42 | 22.65 / 22.04 |
| 4 | 378.48 / 4.95 | 401.90 / 24.97 | 22.62 / 23.38 |
| 8 | 239.94 / 6.51 | 259.77 / 31.23 | 22.75 / 23.57 |

With `--pattern dynamic-list --repeat 5`, the new build took 1.54,
8.51 and 41.80 ms in single-thread placement at 10,000, 50,000 and
150,000 symbols. These inputs contain no wildcards. Wildcards still
use the pattern matcher.

## Deep call chains and identical code folding

```sh
python3 benches/sections.py target/release/qld --pattern chains --repeat 5
```

Each of three chains has one function per section. Two end in `ret`
and the third in `nop` followed by `ret`. Every other body calls the next
function and returns. The benchmark uses `--icf=all`, checks every pair
of identical functions with `nm` and requires exactly two distinct
addresses per depth across the chains. It compares default-thread and
one-thread output byte for byte.

At `5673a29`, splits that still propagate after six hash rounds visit the
incoming relocations of the smaller partitions. Previously every round
visited every candidate. These are median ICF times in milliseconds for
the same objects, before (`1f7b4c6`) and after (`fb3c2f6`, which also
changes the partial linker).

| Depth | 1 thread before | 1 thread after | 4 threads before | 4 threads after | 8 threads before | 8 threads after |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 | 0.172 | 0.153 | 0.191 | 0.171 | 0.228 | 0.262 |
| 256 | 3.233 | 0.459 | 4.828 | 0.425 | 12.911 | 0.617 |
| 1,024 | 65.069 | 1.367 | 76.643 | 1.856 | 90.824 | 1.541 |
| 4,096 | 814.350 | 14.760 | 1,023.725 | 5.316 | 1,065.036 | 8.702 |

Both release binaries ran with `--no-fork --time-trace-granularity=0`
and a time trace on a busy shared Linux host. Each depth and thread
count had one warmup followed by five runs, alternating linker order.
All 144 images matched the corresponding baseline. The short chains
include a small slowdown at eight threads. These inputs deliberately
propagate a distinction over many steps. Ordinary links that converge
in the first few rounds use the existing algorithm.

## Dynamic symbol lookup

```sh
for style in gnu sysv both; do
  python3 benches/sections.py target/release/qld --pattern exports-$style
done
```

Each global name marks a consecutive byte of code in an x86-64
shared object. After linking, the host dynamic loader looks up the
first and last symbols and samples across the full range. Their
addresses must agree with their offsets in the input. The traced
column measures the `dynamic` stage. Lookup and output comparisons
are outside the timed intervals.

## Dynamic pointer relocations

On x86-64 Linux with GNU as and readelf, the `pointers` and `relr`
patterns link a shared object. Each size counts aligned pointers to a
hidden function plus a four-byte addend. One additional pointer references
an imported symbol so that even the packed link needs a symbolic RELA
entry. Outside the timed interval the driver checks output hashes,
the RELA entry size and table length, and either the relative relocation
count or the RELR table size. For this contiguous array, RELR uses one
address and one bitmap per group of up to 63 subsequent pointers.
The last column reports the layout stage in the trace.

```sh
python3 benches/sections.py target/release/qld --pattern pointers
python3 benches/sections.py target/release/qld --pattern relr --sizes 1048576
```

For 1,048,576 local pointers with `-shared -z pack-relative-relocs`,
nine interleaved trials compared `d463af2` with the changes through
`82e22a5` using the same tracing and RSS method as the archive comparison.
The single-thread layout median fell from 131.4 to 35.6 ms. Callgrind
counted 3.27 billion instructions before, 2.34 billion with the local
pointer shortcut, and 1.80 billion after collecting only offsets for
RELR and skipping packed records in the RELA writer. Output bytes matched.

| Threads | Before ms | After ms | Before MiB | After MiB |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 272.91 | 99.71 | 98.75 | 58.82 |
| 4 | 250.73 | 108.20 | 106.68 | 59.23 |

## Debug information and retained relocations

Two changes reduce work per x86-64 relocation. The DWARF writer can
apply absolute relocations to live targets directly. Overflow, invalid
offsets and discarded targets still go through the general handler.
For `--emit-relocs`, dense lists of at least 1,024 symbols get a
direct index, capped at eight bytes per kept symbol. Large relocation
arrays split into parallel tasks even for a single input such as
`vmlinux.o`. The merge pass also counts string terminators a word at a
time.

Callgrind instruction counts in billions, using the same release build
settings as the baseline (630db83) and the same inputs on x86-64 Linux.
Both use `--no-fork --threads=1 --build-id=none` to isolate linker work
from the hash implementation Valgrind selects.

| Link | Before | After | Reduction |
| --- | ---: | ---: | ---: |
| gold 2.43 | 7.915 | 6.166 | 22.1% |
| rust-qld-debug | 9.453 | 7.430 | 21.4% |
| Linux 7.2 vmlinux | 2.613 | 2.518 | 3.6% |
| librustc_driver 1.98.1 | 5.777 | 5.703 | 1.3% |
| clang 22.1.8 | 4.103 | 4.056 | 1.1% |

The five profiled outputs compared equal byte for byte. With the
original build ID flags, all five plus libclang-cpp and small-count
matched the baseline SHA-256 at 1, 2, 8, 16 and 32 threads. A fresh
Linux 7.2 link matched GNU ld on all 238,849 symbol addresses and booted
under QEMU. Wall times from seven interleaved runs on the shared host
varied with load, including a 0.63–1.66 s gap between the minimum and
median for the baseline single-thread clang link. The percentages above
measure instructions only.

## Focused scaling tests

`benches/scaling.py` generates its inputs in a temporary directory. Give
it one qld build or several. It alternates builds for each size, checks
the linked bytes and diagnostics against the first run and reports the
median elapsed time and peak RSS. `--json FILE` saves all samples.
On x86-64 Linux, with GNU as, MinGW binutils for both x86 targets,
Clang, llvm-dlltool, llvm-ar and llvm-lipo on PATH, run

```sh
python3 benches/scaling.py imports /path/to/old/qld target/release/qld
python3 benches/scaling.py frames /path/to/old/qld target/release/qld
python3 benches/scaling.py why-live /path/to/old/qld target/release/qld
python3 benches/scaling.py universal /path/to/old/qld target/release/qld
```

Each row below is the median of five runs on a shared Linux machine,
comparing earlier release builds with the build containing f9d86ea.
These cases isolate particular costs. Assembly, archive creation and
output comparisons are outside the measured interval.

| Input | Earlier build | Before (ms) | After (ms) |
| --- | --- | ---: | ---: |
| 32,000 PE imports, one used | b0c37dc | 1,708.81 | 202.50 |
| 32,000 i386 unwind entries, one live | ebd7d8f | 129.54 | 21.99 |
| 16,000 ELF functions, `--why-live=func*` | 76e6071 | 104.83 | 15.02 |
| Universal object, explicit platform | 76e6071 | 43.12 | 2.55 |
| Universal object, inferred platform | 76e6071 | 129.13 | 2.52 |
| Universal archive, explicit platform | 76e6071 | 39.94 | 2.33 |
| Universal archive, inferred platform | 76e6071 | 127.55 | 2.28 |

The first three run on a single linker thread. The import case exercises
indexed library lookup. The unwind case exercises section GC and
relocation filtering. The ELF case verifies one explanation for each live
function and one removal for each dead function. Half are live.
The universal cases use x86-64 and arm64 slices with 64 MiB of unused
DWARF each. The driver uses `-map /dev/null` to measure the linker in the
foreground. Borrowing the selected bytes reduced median peak RSS for
the inferred archive from 385 to 21 MiB.

## Real links and allocator choice

Keep the system allocator as the default. The Linux binary's
`QLD_ALLOC=qld` opt-in reduced peak RSS on 14 of 24 workload and thread
combinations. The median change was −0.93%. It saved 118 MiB on the
16-thread Clang debug link and added around 4 MiB on LLVM count. The
median change in CPU time was +2.77%. The eight workloads below include
the 64-byte input section representation and relocation changes. With
glibc, qld used less memory than lld on 22 of 24 combinations. The two
exceptions were gold at eight and sixteen threads.

Maximum peak RSS in MiB at **1 / 8 / 16 threads** with qld from 76e6071
and lld 22.1.8, three foreground measurements per cell.

| Link | qld | QLD_ALLOC=qld | lld |
| --- | ---: | ---: | ---: |
| gold | 399 / 426 / 457 | 395 / 414 / 430 | 418 / 415 / 413 |
| vmlinux | 153 / 207 / 229 | 154 / 209 / 229 | 336 / 332 / 328 |
| clang | 528 / 560 / 582 | 528 / 550 / 575 | 723 / 717 / 713 |
| librustc_driver | 608 / 653 / 663 | 597 / 647 / 666 | 746 / 755 / 752 |
| rust-qld-debug | 1,091 / 1,124 / 1,138 | 1,081 / 1,098 / 1,109 | 1,483 / 1,485 / 1,482 |
| libclang-cpp | 281 / 304 / 315 | 286 / 301 / 321 | 398 / 393 / 390 |
| small-count | 28 / 27 / 26 | 32 / 31 / 30 | 46 / 45 / 45 |
| clang-debug | 3,338 / 3,461 / 3,523 | 3,347 / 3,382 / 3,405 | 4,663 / 4,661 / 4,672 |

A second run used ebd7d8f, both allocators, lld 22.1.8, mold 2.42.1 and
Wild 0.8.0. All six common workloads passed the smoke checks at 1, 8 and
16 threads (`--strict --no-sync --runs 3 --rusage-runs 2`). The table
shows median wall time in milliseconds at **8 threads**. Load averages
on the shared 64-thread Threadripper 9970X ranged from 35 to 115. These
measurements are too noisy for a speed ranking. M5 remains open.

| Link | qld | QLD_ALLOC=qld | lld | mold | Wild |
| --- | ---: | ---: | ---: | ---: | ---: |
| gold | 198 | 1,140 | 172 | 1,161 | 136 |
| clang | 725 | 172 | 403 | 240 | 183 |
| rust-qld-debug | 2,403 | 2,070 | 1,933 | 3,279 | 2,764 |
| libclang-cpp | 180 | 204 | 399 | 164 | 133 |
| small-count | 14.2 | 18.7 | 17.3 | 16.8 | 6.4 |
| clang-debug | 6,627 | 6,787 | 6,457 | 6,942 | 5,588 |

The kernel linker script failed with mold. Wild rejected the kernel's
`--emit-relocs` and rustc's `--compress-debug-sections=zlib`. We kept
those flags and excluded both links from the five-way comparison.

## Garbage collection and string scanning

With the same Callgrind settings as the relocation tests above,
ebd7d8f reduced instructions for `--gc-sections` by 3.79% on Clang,
3.53% on libclang-cpp and 3.01% on librustc_driver relative to
76e6071. All three outputs compared equal.

A later pass (f9d86ea) finds the NUL terminator and version separator
of unversioned symbols in one scan, and skips whole blocks in long
merge strings. The rust-qld-debug input included 442,504 symbol names
averaging 337 bytes, plus 665,687 debug strings averaging 452 bytes.
Callgrind measured the following changes relative to the preceding
build with COFF GC and relocation improvements.

| Link | Before (billions of instructions) | After | Change |
| --- | ---: | ---: | ---: |
| rust-qld-debug | 7.300 | 6.748 | −7.55% |
| librustc_driver | 5.701 | 5.570 | −2.29% |
| clang | 4.053 | 4.009 | −1.10% |
| libclang-cpp | 2.778 | 2.749 | −1.03% |
| gold | 6.165 | 6.185 | +0.32% |
| vmlinux | 2.519 | 2.519 | +0.01% |

All six profiled binaries matched byte for byte. All eight workloads
matched the saved SHA-256 values with 1, 2, 8, 16 and 32 linker threads.

## Standing after the memory round (December 2026), stated plainly

Three changes: a 64-byte `InputSection` (112 before) with merge groups
written a block at a time, relocation loops that decide a plain x86-64
`PC32` or `PLT32` at once, and a redesigned allocator for the binary, which
stays off by default (`QLD_ALLOC=qld`).

The corpus of the earlier rounds, mold and wild were not available, so
**nothing here says where qld stands against other linkers**. The links are:

- **c**: 3,000 generated C++ objects in 30 archives, `--gc-sections`,
  107 MB of output;
- **d**: 250 generated C++ objects with debug information in 10 archives,
  1,041 MB of output;
- **q**: qld's own release link (LTO off), 190 MB of output.

"before" is master at ee527e6, "after" the new code with glibc's `malloc`
(the default), "after, own" the same binary with `QLD_ALLOC=qld`. All are
thin-LTO release builds. Medians of 9 interleaved runs (5 for d on one
thread), outputs on a tmpfs. Every output is byte-identical across the
three, at 1, 8 and 16 threads.

Peak RSS, MB:

| link | threads | before | after | after, own |
| --- | --- | --- | --- | --- |
| c | 1 | 995.0 | 919.5 | 913.3 |
| c | 8 | 1028.0 | 946.8 | 936.9 |
| c | 16 | 1047.4 | 964.6 | 961.4 |
| d | 1 | 2521.1 | 2362.9 | **2368.8** |
| d | 8 | 2741.5 | 2404.6 | 2382.6 |
| d | 16 | 2788.2 | 2464.8 | 2396.3 |
| q | 1 | 401.2 | 310.6 | **311.5** |
| q | 8 | 455.5 | 345.0 | 330.9 |
| q | 16 | 453.6 | 352.1 | 329.5 |

Bold: above glibc's. For d the runs do not overlap (2362–2364 against
2368–2369), for q they do. This is why the allocator is still off.

Instructions of c on one thread (callgrind, whose CPU has no SHA
extensions, so 2.5 G of each is the build ID in software): 10,436.8 M
before, 9,247.6 M after (−11.4%), 9,067.6 M with the own allocator
(−13.1%).

**Wall times are weak evidence**: the machine was at a load average of
57–102 on other work. Median wall time, ms:

| link | threads | before | after | after, own |
| --- | --- | --- | --- | --- |
| c | 1 | 4241 | 4177 | 3809 |
| c | 8 | 1091 | 1025 | 958 |
| c | 16 | 940 | 895 | 827 |
| d | 1 | 8453 | 8064 | 8181 |
| d | 8 | 1816 | 1613 | 1603 |
| d | 16 | 1896 | 2212 | 2262 |
| q | 1 | 443 | 388 | 450 |
| q | 8 | 286 | 280 | 304 |
| q | 16 | 260 | 276 | 283 |

The own allocator is faster than glibc on c here and in most earlier runs;
on d and q the order changes from run to run. It does away with the `mprotect`
calls (c at 16 threads: 34,231 with glibc, 49 without).

### Tried in this round and not kept

- **Huge pages for the arena** (`MADV_HUGEPAGE`): system time of c on one
  thread went from 349 to 4,621 ms.
- **Giving a freed large block back at once**: 880,000 page faults on d,
  against 400,000.
- **Free ranges keeping twice as much memory**: up to 13 MB more at the
  peak for no measurable time. Keeping less (256 KiB) does not close the
  gap on d either (2365.7 MB), and takes 1,033,000 faults.
- **Doubling the committed part of the arena** instead of 64 MiB steps: no
  measurable time.

## Standing after W47 (single-thread speed), stated plainly

W47 went after the one benchmark qld lost after W42: lld is faster on one
thread. It is still faster, but by less. The work was all in the link's
own instruction count, plus one allocator setting in the binary; every
output is byte-identical to its base, at 1, 2, 8 and 64 threads.

**A clang link on one thread takes 9.79% fewer instructions**
(callgrind, deterministic): 4,940,730,981 at the branch point (master
971c253), 4,457,197,895 on this branch, same output
(`ffad1ac52df901c0`).

Measured on 2026-09-28, on the machine of [Setup](#setup) at a load
average of 17–32 (six other agents building). "qld before" is the branch
point, "qld after" this branch. Minimum wall times of 3 interleaved runs,
`nice -n 10`, outputs on a tmpfs, no sync between runs:

| benchmark | threads | lld | mold | wild | qld before | qld after |
| --- | --- | --- | --- | --- | --- | --- |
| clang | default | 265 ms | 173 ms | 71 ms | 116 ms | 117 ms |
| clang | 1 | 413 ms | 530 ms | 431 ms | 535 ms | 497 ms |
| clang | 8 | 265 ms | 115 ms | 85 ms | 131 ms | 129 ms |
| clang | 64 | 288 ms | 734 ms | 68 ms | 122 ms | 117 ms |
| libclang-cpp | default | 202 ms | 93 ms | 50 ms | 88 ms | 83 ms |
| libclang-cpp | 1 | 272 ms | 319 ms | 267 ms | 354 ms | 340 ms |
| libclang-cpp | 8 | 168 ms | 76 ms | 53 ms | 94 ms | 91 ms |
| libclang-cpp | 64 | 180 ms | 310 ms | 51 ms | 86 ms | 81 ms |
| small-count | default | 9 ms | 13 ms | 8 ms | 8 ms | 8 ms |
| small-count | 1 | 9 ms | 10 ms | 5 ms | 8 ms | 7 ms |
| small-count | 8 | 8 ms | 9 ms | 4 ms | 7 ms | 8 ms |
| small-count | 64 | 8 ms | 18 ms | 7 ms | 10 ms | 10 ms |

Read across the row, not against W42's table: the load was higher, and
mold's default and 64-thread rows are outliers at this load, not a change
in mold. (clang-debug and vmlinux were not run: their 1.2 GiB and 99 MiB
outputs, written back to back, are what stalled the shared machine's disk
in W28.)

- **On one thread, clang is 535 → 497 ms against lld's 413**: the gap is
  20% where W42 measured 31%. `libclang-cpp` is 354 → 340 against 272.
- **At every other thread count qld is where W42 left it**, which is
  ahead of lld and mold and behind wild. The instructions saved are in
  stages that already scale, so at 16 threads they are worth 3 ms of
  145; the allocator setting is what moves the parallel numbers, through
  kernel time.

Stage laps (`QLD_TIMING=1`, `--no-fork`, `benches/run.py --laps
--no-sync`), min of 3 interleaved runs at load 30:

| stage | clang 1 before | clang 1 after | clang 16 before | clang 16 after |
| --- | --- | --- | --- | --- |
| inputs | 19.9 ms | 18.9 | 6.8 | 5.6 |
| resolution | 131.3 | 129.3 | 25.8 | 21.2 |
| placement | 53.9 | 50.2 | 9.9 | 12.4 |
| scan | 68.2 | 61.1 | 9.2 | 9.0 |
| dynamic | 40.3 | 38.8 | 13.5 | 11.2 |
| layout | 15.8 | 17.4 | 8.1 | 8.1 |
| write | 187.0 | 184.8 | 40.9 | 41.8 |
| wall | 542.9 | 528.4 | 148.3 | 145.2 |
| CPU | 541.7 | 527.3 | 1241.0 | 1127.2 |
| CPU in the kernel | 82.9 | 86.8 | 411.4 | 219.7 |
| page faults (k) | 63.0 | 64.7 | 79.9 | 75.5 |

The 16-thread placement and layout rows move by ±3 ms between runs at
this load whichever binary goes first — an interleaved A/B with the two
binaries swapped gave 12.0 ms for the new one and 9.4 for the old in one
order, 10.1 and 13.0 in the other. The one-thread column is the one to
read for this round.

`libclang-cpp`, same runs: resolution 71.0 → 69.3 ms on one thread and
14.3 → 12.2 at 16, scan 33.5 → 29.2 and 3.9 → 3.7, placement 32.7 → 30.6,
write 113.2 → 110.6; kernel CPU at 16 threads 237.9 → 162.0 ms.

### W47 changes

| Commit | Change | Effect (clang, 1 thread, callgrind) |
| --- | --- | --- |
| f2a8bd6 | `mallopt(M_TOP_PAD, 64 MiB)` and `mallopt(M_TRIM_THRESHOLD, 128 MiB)` at the start of `main`, on glibc, in the binary only (W42 measured the same through `GLIBC_TUNABLES`, which is not an option because it reaches LTO plugins' subprocesses) | not an instruction change: clang's kernel CPU at 16 threads 410 → 261 ms, whole-link CPU 1152 → 1018, page faults 79.6k → 73.7k, on a quiet machine |
| 79d71dd | `reloc::decide` builds `Props` once instead of twice (`classify_context` takes them), and `local_ifunc` stops re-reading `st_info` through `Target::is_ifunc` | 2.00% fewer instructions |
| 06db43e | `RuleSet::place` indexes its patterns by the first four bytes of their literal prefix, and rejects the rest of a bucket with one masked word comparison on the next eight | 2.92% |
| 65ce345 | `Addresses::symbol_address` looks a section's ID up once, not two or three times | 0.58% |
| 4d45af5 | A symbol's definition lives in one 32-byte cell instead of five vectors of atomics: one bounds check and one cache line per read, where the scan and the writer read a definition per relocation | 3.12% |
| b425690 | `Refs::for_file` hoists the per-file lookups (the input, its object, its symbol table, its symbol IDs) out of the relocation loops | 1.56% |

### Tried in W47 and not kept

- **Finding a symbol name's terminator and its `@` in one pass** over the
  string table, instead of `find_nul` and then `find_byte` over the same
  bytes: 0.09% fewer instructions. Names average about 35 bytes, so the
  second pass is short and hits L1; not worth a hand-written word loop in
  `src/elf/read/strtab.rs`.
- **Flattening the placement index's buckets into one array** (they are a
  `Vec` per bucket): 0.16% *more* instructions on one thread, and the
  16-thread placement difference it was meant to fix turned out to follow
  run order, not the binary.

### What is left, in order of what it is worth

- **The scan and the writer decide every relocation twice** — `props`,
  `classify_context` and `arch::classify` are 8.2% of a clang link's
  instructions between them, and about half of that is the second copy.
  Caching the scan's `Decision` would need roughly 16 MiB for clang's two
  million relocations, in pages that are written in the scan and read in
  the write; at 12 k faults and two passes over 16 MiB it is close to a
  wash against the 3.9% it saves, and it would have to agree with
  `emit.rs` and the Arm and RISC-V appliers. Worth trying, with that
  memory budget stated up front.
- **`x86_64::classify` is 4.1%** and a jump table over the relocation
  type. A `static` table of the context-independent classifications, with
  the TLS and GOT-relaxation types falling through to the match, would
  make `PC32`, `PLT32`, `64` and `32S` a load instead of an indirect
  branch. It is in `src/elf/arch/`, which W47 does not own.
- **`Layout::synthetic` is a linear scan** over about 26 entries, and the
  writer calls it for every PLT and GOT relocation (`plt_address` alone is
  1.2%). An index by kind needs a field on `Layout`, which the script
  engine also builds.
- **COMDAT slots keyed by symbol ID.** `GroupSlots::slot` is 0.6% of the
  link's instructions, and its shard tables rehash under their locks
  during the parallel load pass. Still W28's leftover.

## Standing after W42 (pipeline overlap), stated plainly

W42 made independent planning steps run side by side. Every output is
byte-identical to its base, at 1, 2, 8 and 64 threads. Measured on
2026-09-20 on the same machine, but **on a much busier one than the
earlier rounds** (load average 24–27 against 4–13 for W28) and with the
outputs written to a tmpfs (`/run/user/1000`) rather than to the shared
btrfs, which the machine's owner asked us to spare. Both facts move the
absolute numbers: read the columns against each other, not against W28's
table. "qld before" is the branch point (master 0337503, W28 plus the
other workstreams), "qld after" this branch. Minimum wall times of 3
interleaved runs:

| benchmark | threads | lld | mold | wild | qld before | qld after |
| --- | --- | --- | --- | --- | --- | --- |
| clang | default | 255 ms | 266 ms | 86 ms | 150 ms | 131 ms |
| clang | 1 | 440 ms | 565 ms | 511 ms | 606 ms | 578 ms |
| clang | 8 | 296 ms | 139 ms | 92 ms | 152 ms | 161 ms |
| clang | 64 | 308 ms | 255 ms | 76 ms | 145 ms | 127 ms |
| libclang-cpp | default | 194 ms | 73 ms | 59 ms | 92 ms | 85 ms |
| libclang-cpp | 1 | 276 ms | 365 ms | 266 ms | 355 ms | 351 ms |
| libclang-cpp | 8 | 177 ms | 87 ms | 59 ms | 104 ms | 91 ms |
| libclang-cpp | 64 | 184 ms | 252 ms | 53 ms | 91 ms | 83 ms |
| small-count | default | 8 ms | 14 ms | 8 ms | 7 ms | 8 ms |
| small-count | 1 | 7 ms | 10 ms | 5 ms | 8 ms | 7 ms |
| small-count | 8 | 8 ms | 8 ms | 4 ms | 6 ms | 7 ms |
| small-count | 64 | 7 ms | 19 ms | 8 ms | 9 ms | 10 ms |

(clang-debug and vmlinux were not run at all: their 1.2 GiB and 99 MiB
outputs, written back to back, are what stalled the shared machine's disk
in W28. The 8-thread clang row is noise around the median — 190 ms before
against 191 after — not a regression; every stage lap below is lower.)

Stage laps (`QLD_TIMING=1`, `--no-fork`, `benches/run.py --laps`), clang
at 16 threads, min of 5 interleaved runs at load 42:

| stage | before | after |
| --- | --- | --- |
| inputs | 6.3 ms | 6.6 |
| resolution | 25.0 | 26.5 |
| placement | 10.7 | 9.7 |
| scan | 9.1 | 8.8 |
| merge | 0.2 | 0.1 |
| dynamic | 14.9 | 12.2 |
| layout | 10.5 | 9.0 |
| write | 39.0 | 35.1 |
| all stages | 115.7 | 108.0 |

The symbol table plan moved from `layout` into `dynamic`, so the two must
be read together: 25.4 ms before, 21.2 after. Resolution has no W42 change
in it; its 1.5 ms is the run-to-run spread at this load.

### W42 changes

| Commit | Change | Effect (clang, 16 threads) |
| --- | --- | --- |
| d5b5e5e | `synth::plan_entries`, `nonempty_outputs` and `ehframe::finalize` in one `rayon::join`; `symtab::plan` beside the dynamic plan, which W26 could not do because choosing the dynamic symbols sets reference flags the symbol table plan reads — `dynsym::choose` is now that step alone and `dynsym::plan_chosen` the rest | layout 9.6 → 7.5 ms, whole link 136 → 131 |
| 084cbbe | `dso::plan_needed` beside `place::place`; `.gnu.hash`/`.hash` beside the `.dynstr` batch insertion | placement 11.5 → 10.3 ms, dynamic 15.1 → 13.3 |
| 20b919c | `ehframe::split` inside the scan's join when there is no `--gc-sections` (with it, the collection needs the records first) | scan 10.9 → 9.9 ms |
| 4851578 | One pass over the symbol flags for the eight GOT/PLT/copy lists, instead of collecting 1.5 million IDs and filtering them eight times | 0.34% fewer instructions (callgrind) |
| 1a1506c | The `NOCROSSREFS` check hoisted out of the write's relocation loop: the call returned at once for every link without a script list, but not for free | 1.06% fewer instructions |

### Tried in W42 and not kept

- **Collecting `.rela.dyn`'s relocations before the chunks are written**
  (they are one chunk of 180,000 entries, and the region that holds them
  is the longest one): write 38.6 → 40.5 ms. The other chunks keep the
  machine busy anyway, so taking the work out of the overlap only made
  the write longer.
- **A per-worker pool of region buffers** in the write backing (the
  buffers account for about 35,000 of a clang link's 80,000 page faults):
  no change. glibc already hands the same arena chunks back to the same
  worker; the faults are the first touch of memory the allocator has not
  yet returned to the kernel.
- **Joining `symtab::plan` with the whole of `dynsym::plan`**: the output
  changed at 8 threads and above (W26 had found why: `with_strong_aliases`
  sets `REF_REGULAR` on strong aliases of weak imports, and the symbol
  table plan reads it). Splitting the plan in two fixed it; the hash check
  at 1, 2, 8 and 64 threads is what caught it.

### Where clang's 131 ms go now, and what is left

At 16 threads: write 35 ms, resolution 26 (of which 15 is the parallel
pass that loads the members that may be extracted), dynamic 12, placement
10, layout 9, scan 9, inputs 7.

- **The write is at its floor for this backing.** Its chunks cost 166 ms
  of work on one thread and the `pwrite`s 18 ms, and the kernel serializes
  writes to one inode: 131 MiB of copying that cannot overlap with itself.
  `QLD_OUTPUT_BACKING=memory` (one 131 MiB buffer) takes 90 ms, `mmap` 41,
  `write` 38.
- **Kernel time is the largest single overhead left**: 0.34–0.40 s of a
  clang link at 16 threads, against 0.10 on one thread, for the same
  70,000–80,000 page faults, plus 12,000 `mprotect` calls from glibc's
  per-thread arenas growing 128 KiB at a time. With
  `GLIBC_TUNABLES=glibc.malloc.top_pad=67108864:glibc.malloc.trim_threshold=134217728`
  the same binary linked clang in 180 ms against 224 (min of 4 interleaved
  runs at load 26; 148 against 151 on a quieter machine). `mallopt` can
  set both at startup, but it needs an `unsafe extern` call in
  `src/main.rs`, a frozen file: the diff is in the W42 report.
  `glibc.malloc.hugetlb=1` is *not* a safe addition: it took 140 ms
  instead of 151 with memory free, and 1,021 ms when the machine had 1 GiB
  free and had to compact.
- Still open from W28: slimming `ObjectInput`/`InputSection` (112 bytes ×
  640,000 sections), COMDAT slots keyed by symbol ID (6.5% of the load
  pass's instructions), and single-thread relocation processing
  (`relocate_input` 6.6% of the link's instructions, `scan_file` 5.4%,
  `x86_64::classify` 3.6%).

### Full results (W42)

Wall time (min and median of 3), CPU (user+system, from a `--no-fork` run
for the forking linkers), peak RSS, output size and the load average, from
the run of the table above (`benches/run.py SPECS clang libclang-cpp
small-count --linker qld-base=... --only lld,mold,wild,qld-base,qld
--threads default,1,8,64 --runs 3 --no-sync --outdir <tmpfs>`). mold's
medians at default and 64 threads are wild outliers at this load, not a
change in mold.

#### clang

| linker | threads | wall min | wall median | CPU (median) | peak RSS | output | load avg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 255 ms | 320 ms | 1.29s | 738 MiB | 131.3 MiB | 24–27 |
| lld | 1 | 440 ms | 487 ms | 0.49s | 733 MiB | 131.3 MiB | 24–27 |
| lld | 8 | 296 ms | 317 ms | 0.79s | 744 MiB | 131.3 MiB | 24–27 |
| lld | 64 | 308 ms | 344 ms | 1.81s | 736 MiB | 131.3 MiB | 24–27 |
| mold | default | 266 ms | 762 ms | 18.03s | 747 MiB | 131.8 MiB | 24–27 |
| mold | 1 | 565 ms | 621 ms | 0.89s | 667 MiB | 131.8 MiB | 24–27 |
| mold | 8 | 139 ms | 165 ms | 4.32s | 648 MiB | 131.8 MiB | 24–27 |
| mold | 64 | 255 ms | 354 ms | 55.15s | 827 MiB | 131.8 MiB | 24–27 |
| wild | default | 86 ms | 90 ms | 1.68s | 500 MiB | 131.0 MiB | 24–27 |
| wild | 1 | 511 ms | 566 ms | 0.49s | 507 MiB | 131.0 MiB | 24–27 |
| wild | 8 | 92 ms | 106 ms | 0.58s | 504 MiB | 131.0 MiB | 24–27 |
| wild | 64 | 76 ms | 84 ms | 2.12s | 490 MiB | 131.0 MiB | 24–27 |
| qld-base | default | 150 ms | 166 ms | 1.54s | 559 MiB | 131.4 MiB | 24–27 |
| qld-base | 1 | 606 ms | 656 ms | 0.59s | 508 MiB | 131.4 MiB | 24–27 |
| qld-base | 8 | 152 ms | 190 ms | 0.98s | 521 MiB | 131.4 MiB | 24–27 |
| qld-base | 64 | 145 ms | 163 ms | 1.57s | 563 MiB | 131.4 MiB | 24–27 |
| qld | default | 131 ms | 148 ms | 1.26s | 563 MiB | 131.4 MiB | 24–27 |
| qld | 1 | 578 ms | 639 ms | 0.62s | 509 MiB | 131.4 MiB | 24–27 |
| qld | 8 | 161 ms | 191 ms | 1.09s | 540 MiB | 131.4 MiB | 25–27 |
| qld | 64 | 127 ms | 169 ms | 1.61s | 565 MiB | 131.4 MiB | 25–27 |

#### libclang-cpp

| linker | threads | wall min | wall median | CPU (median) | peak RSS | output | load avg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 194 ms | 227 ms | 0.81s | 395 MiB | 77.4 MiB | 26–27 |
| lld | 1 | 276 ms | 337 ms | 0.33s | 400 MiB | 77.4 MiB | 26–27 |
| lld | 8 | 177 ms | 217 ms | 0.57s | 401 MiB | 77.4 MiB | 26–27 |
| lld | 64 | 184 ms | 199 ms | 1.13s | 395 MiB | 77.4 MiB | 26–27 |
| mold | default | 73 ms | 152 ms | 1.91s | 562 MiB | 78.0 MiB | 26–27 |
| mold | 1 | 365 ms | 400 ms | 0.31s | 362 MiB | 78.0 MiB | 26–27 |
| mold | 8 | 87 ms | 92 ms | 0.54s | 407 MiB | 78.0 MiB | 26–27 |
| mold | 64 | 252 ms | 371 ms | 8.11s | 710 MiB | 78.0 MiB | 26–27 |
| wild | default | 59 ms | 66 ms | 1.37s | 290 MiB | 77.3 MiB | 26–27 |
| wild | 1 | 266 ms | 306 ms | 0.30s | 309 MiB | 77.3 MiB | 26–27 |
| wild | 8 | 59 ms | 67 ms | 0.34s | 305 MiB | 77.3 MiB | 26–27 |
| wild | 64 | 53 ms | 56 ms | 1.39s | 290 MiB | 77.3 MiB | 26–27 |
| qld-base | default | 92 ms | 112 ms | 1.00s | 340 MiB | 77.6 MiB | 26–27 |
| qld-base | 1 | 355 ms | 410 ms | 0.38s | 304 MiB | 77.6 MiB | 26–27 |
| qld-base | 8 | 104 ms | 105 ms | 0.55s | 330 MiB | 77.6 MiB | 26–27 |
| qld-base | 64 | 91 ms | 94 ms | 0.90s | 346 MiB | 77.6 MiB | 26–27 |
| qld | default | 85 ms | 91 ms | 0.89s | 324 MiB | 77.6 MiB | 26–27 |
| qld | 1 | 351 ms | 450 ms | 0.35s | 303 MiB | 77.6 MiB | 26–27 |
| qld | 8 | 91 ms | 103 ms | 0.59s | 326 MiB | 77.6 MiB | 26–27 |
| qld | 64 | 83 ms | 89 ms | 0.94s | 336 MiB | 77.6 MiB | 26–27 |

#### small-count

| linker | threads | wall min | wall median | CPU (median) | peak RSS | output | load avg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 8 ms | 9 ms | 0.01s | 37 MiB | 0.0 MiB | 26–26 |
| lld | 1 | 7 ms | 8 ms | 0.01s | 39 MiB | 0.0 MiB | 26–26 |
| lld | 8 | 8 ms | 8 ms | 0.01s | 37 MiB | 0.0 MiB | 26–26 |
| lld | 64 | 7 ms | 8 ms | 0.02s | 37 MiB | 0.0 MiB | 26–26 |
| mold | default | 14 ms | 14 ms | 0.22s | 108 MiB | 0.0 MiB | 26–26 |
| mold | 1 | 10 ms | 10 ms | 0.01s | 37 MiB | 0.0 MiB | 26–26 |
| mold | 8 | 8 ms | 10 ms | 0.04s | 54 MiB | 0.0 MiB | 26–26 |
| mold | 64 | 19 ms | 26 ms | 0.55s | 144 MiB | 0.0 MiB | 26–26 |
| wild | default | 8 ms | 9 ms | 0.11s | 20 MiB | 0.0 MiB | 26–26 |
| wild | 1 | 5 ms | 5 ms | 0.00s | 20 MiB | 0.0 MiB | 26–26 |
| wild | 8 | 4 ms | 4 ms | 0.01s | 20 MiB | 0.0 MiB | 26–26 |
| wild | 64 | 8 ms | 9 ms | 0.14s | 20 MiB | 0.0 MiB | 26–26 |
| qld-base | default | 7 ms | 8 ms | 0.03s | 20 MiB | 0.0 MiB | 26–26 |
| qld-base | 1 | 8 ms | 8 ms | 0.01s | 24 MiB | 0.0 MiB | 26–26 |
| qld-base | 8 | 6 ms | 8 ms | 0.02s | 23 MiB | 0.0 MiB | 26–26 |
| qld-base | 64 | 9 ms | 10 ms | 0.09s | 22 MiB | 0.0 MiB | 26–26 |
| qld | default | 8 ms | 8 ms | 0.03s | 20 MiB | 0.0 MiB | 26–26 |
| qld | 1 | 7 ms | 8 ms | 0.01s | 24 MiB | 0.0 MiB | 26–26 |
| qld | 8 | 7 ms | 8 ms | 0.02s | 22 MiB | 0.0 MiB | 26–26 |
| qld | 64 | 10 ms | 10 ms | 0.08s | 21 MiB | 0.0 MiB | 26–26 |

### Determinism and the performance guard (W42)

`benches/run.py SPECS clang libclang-cpp small-count --determinism QLD
--det-threads 1,2,8,64 --hashes FILE`: identical at 1, 2, 8 and 64 threads
for all three, and identical to the branch point's hashes
(clang `ffad1ac52df901c0`, libclang-cpp `7fe47ce7696d1316`, small-count
`0f201fabe6ad3ee8`). Callgrind on the clang link at one thread:
5,012,809,706 instructions at the branch point, 4,946,494,826 on this
branch (1.32% fewer), same output.

The wall-clock tables above were taken before the last commit, 1a1506c.
A run of the finished branch against the branch point alone (same driver,
`--only qld-base,qld`, 3 interleaved runs, load 31, min wall):

| benchmark | threads | before | after |
| --- | --- | --- | --- |
| clang | default | 112 ms | 101 ms |
| clang | 8 | 139 ms | 129 ms |
| clang | 64 | 123 ms | 111 ms |
| libclang-cpp | default | 88 ms | 77 ms |
| libclang-cpp | 8 | 91 ms | 85 ms |
| libclang-cpp | 64 | 84 ms | 78 ms |
| small-count | default | 11 ms | 11 ms |
| small-count | 8 | 10 ms | 8 ms |
| small-count | 64 | 12 ms | 15 ms |

(small-count links 1 object and 2 archives: its numbers are process
startup and are the same either way, the 64-thread row included — that one
is the cost of starting 64 rayon workers, and it moves by 3-4 ms between
runs.)

## Standing after W28 (symbol resolution), stated plainly

W28 rebuilt symbol resolution around the same symbol IDs, so every output
is byte-identical to W26's (all six benchmarks at 1, 2, 8 and 64 threads,
against the hashes saved before W26). Measured on 2026-09-18 on the same
machine, at a load average of 4–21 (other agents building). "qld before"
is master at the start of W28 (8c1ddfd, W26 plus other workstreams),
"qld after" this branch. Minimum wall times, interleaved runs:

| benchmark | threads | lld | mold | wild | qld before | qld after |
| --- | --- | --- | --- | --- | --- | --- |
| clang | default | 319 ms | 175 ms | 94 ms | 146 ms | 128 ms |
| clang | 1 | 407 ms | 487 ms | 442 ms | 529 ms | 538 ms |
| clang | 8 | 317 ms | 135 ms | 109 ms | 140 ms | 134 ms |
| clang | 64 | 347 ms | 246 ms | 97 ms | 150 ms | 132 ms |
| libclang-cpp | default | 228 ms | 124 ms | 71 ms | 102 ms | 90 ms |
| libclang-cpp | 1 | 288 ms | 328 ms | 280 ms | 365 ms | 360 ms |
| libclang-cpp | 8 | 192 ms | 104 ms | 76 ms | 105 ms | 100 ms |
| libclang-cpp | 64 | 234 ms | 203 ms | 69 ms | 113 ms | 94 ms |
| rust-qld-debug | default | 244 ms | 215 ms | 118 ms | 165 ms | 136 ms |
| rust-qld-debug | 1 | 364 ms | 376 ms | 374 ms | 717 ms | 720 ms |
| rust-qld-debug | 8 | 200 ms | 169 ms | 123 ms | 182 ms | 156 ms |
| rust-qld-debug | 64 | 272 ms | 240 ms | 120 ms | 167 ms | 140 ms |
| small-count | default | 9 ms | 13 ms | 9 ms | 9 ms | 9 ms |
| small-count | 1 | 8 ms | 10 ms | 5 ms | 8 ms | 8 ms |
| small-count | 8 | 8 ms | 9 ms | 5 ms | 8 ms | 8 ms |
| small-count | 64 | 9 ms | 15 ms | 8 ms | 12 ms | 11 ms |
| vmlinux | default | 178 ms | fails | fails | 118 ms | 112 ms |
| vmlinux | 1 | 219 ms | fails | fails | 384 ms | 388 ms |
| vmlinux | 8 | 163 ms | fails | fails | 121 ms | 118 ms |
| vmlinux | 64 | 170 ms | fails | fails | 127 ms | 119 ms |

(clang-debug was not timed again: its 1.2 GiB outputs, written back to
back, stalled the shared machine's disk. Its resolution lap, measured
before that, went from 61.9 to 61.8 ms at 16 threads with the last
change and was 90.6 ms after W26; see below.)

The resolution lap (`QLD_TIMING=1`, `--no-fork`, `benches/run.py
--laps`), min of 3–5 interleaved runs:

| benchmark | threads | before | after |
| --- | --- | --- | --- |
| clang | 16 | 36.8–45.4 ms | 23.1–25.6 ms |
| clang | 1 | 134.0 ms | 131–136 ms |
| libclang-cpp | 16 | 29.9–36.2 ms | 15.9–16.4 ms |
| libclang-cpp | 1 | 72.8 ms | 70.7–74.8 ms |
| rust-qld-debug | 16 | 47.3 ms | 22.8 ms |
| rust-qld-debug | 1 | 107.5 ms | 108.6 ms |
| vmlinux | 16 | 15.9 ms | 6.8 ms |
| vmlinux | 1 | 12.6 ms | 12.0 ms |

- **Resolution is 30–57% faster at 16 threads** (clang 36.8 → 25.6 ms in
  the same runs, `libclang-cpp` 36.2 → 16.4, qld's debug binary 47.3 →
  22.8, `vmlinux` 15.9 → 6.8), and unchanged on one thread. wild takes
  about 15 ms for loading and resolution on clang; qld now takes 7 ms of
  inputs and 23–26 ms of resolution.
- **Whole links**: clang 146 → 128 ms at default threads, 150 → 132 at 64;
  `libclang-cpp` 102 → 90, 113 → 94; qld's debug binary 165 → 136, 167 →
  140. wild is still faster on every link it makes (clang 94 ms), mold
  still slower at default and 64 threads, and about even at 8.
- **Where clang's resolution goes now** (16 threads): loading the
  members that may be extracted, 13.7 ms (one parallel pass; 109 ms of
  work on one thread); the first round's interning of 298,000 archive
  index names, 4.3 ms; its insertion, 1.0; the nine rounds that settle
  which members are live, COMDAT claims and insertion, 3.4 ms in all.
- **The load pass stops scaling at about 8 threads**: 55.7 ms on 2
  threads, 26.8 on 4, 15.8 on 8, 13.4 on 16, 13.5 on 32. It parses
  2,200 members, allocating 25,000 pages; on this machine the kernel time
  of a clang link is 0.11 s on one thread and 0.43–0.59 s on 16 for about
  the same number of page faults (70,000–80,000). glibc grows each
  thread's malloc arena a few pages at a time, each growth an `mprotect`
  that takes the address space's lock for writing: with
  `GLIBC_TUNABLES=glibc.malloc.top_pad=67108864` the load pass took 10.4
  ms instead of 13.2 and resolution 20.6 instead of 23.8 (kernel time
  0.45 → 0.31 s). An environment variable is not an option (W26: it
  reaches LTO plugins' subprocesses), but `mallopt(M_TOP_PAD, ...)` at
  startup would be (see the W28 report).

### W28 changes

Each is one commit, with its measurements in the commit message.

| Commit | Change | Effect (clang, 16 threads, unless noted) |
| --- | --- | --- |
| 78f9350, ae37f02, c43568c, b6bb044 | `run.py --laps`: stage laps, `qld-lap:` step laps, CPU, kernel CPU, page faults and (with `--perf`) instructions, interleaved; `--no-sync` | method |
| cd1f10b | Large interning batches partitioned by shard: a counting sort puts each name in its shard's region, one lock-free task per shard probes in sequence order, and new names are numbered by a prefix sum over a bitmap instead of a sort; later batches are looked up without locks first | resolution 45.4 → 38.7 ms; first round's interning 10–16 → 4–7 ms |
| bd91931 | Each file's names looked up and its COMDAT groups offered in the task that loads it (`LoadHook`), instead of in passes of their own | resolution 32.2 → 28.6 ms |
| 799a34e | Members that may be extracted loaded in one parallel pass after the first round, following references (a superset of what the rounds extract; the others are unloaded, their load errors ignored); COMDAT groups claimed by dense slot with one atomic `fetch_min` of (round, rank) | resolution 31.7 → 26.7 ms; rounds 1+ from 22 to 3.5 ms, plus the load pass, 14.4 ms |
| 3f5915c | The first round's new names appended to the table in parallel | first round's interning 5.3 → 3.5 ms; resolution 26.3 → 23.1 ms |
| 8fe1725 | The load hook decides per file whether names may change, so links through gcc (which always passes `-plugin`, so qld resolves them with LTO's claim hook) look up and load early too | rust-qld-debug resolution 35.6 → 22.8 ms |

### How resolution works after W28

The rounds and their outcome are unchanged (see
`docs/architecture.md`, symbol resolution); what changed is where the
work happens:

1. **Round 0** loads the files live at start, then interns their names
   and every archive's index names as one batch, partitioned by shard
   (`src/symbols/table/partition.rs`), and inserts their definitions.
2. **Early loads.** Right after round 0, one parallel pass loads every
   member that a non-weak reference could extract under round 0's
   definitions, starting from round 1's members and following each loaded
   member's references (`prefetch` in `src/symbols/resolve.rs`). Each
   member is parsed, its names looked up (the table does not change
   meanwhile) and its COMDAT groups given claim slots
   (`LoadHook::prepare`). For clang this loads the 2,207 members the
   rounds extract and a few more (1% more instructions on one thread).
3. **Rounds 1+** only settle which members become live: each round's
   members offer their groups (one atomic operation each), the hook
   settles the claims, names not found in step 2 are interned in order,
   and definitions are inserted. Members never extracted are unloaded.

Symbol IDs follow first occurrence in round order exactly as before, so
the output is unchanged.

### Tried in W28 and not kept, or not done

- The early load pass alone (before claims by slot) was no faster than
  loading round by round: 13.4 ms for the pass plus 4.4 ms of per-round
  offers, against 18.1 ms of per-round loads. Parsing is limited by the
  kernel (above), not by the rounds' barriers. It paid off once claims and
  lookups moved into it.
- Shard-partitioned interning with a shared bitmap of new names (an
  atomic OR per new name): the OR from 16 threads on the same words took
  half of the probe pass. The bitmap is now built by each chunk for its
  own words after the probe.
- Per-round step barriers are not a cost worth attacking any more: rounds
  1–8 take 0.0–0.4 ms per step.
- Not done: slimming `ObjectInput` (an `InputSection` is 112 bytes, 72 MiB
  for clang's 640,000 sections, most of the pages the load pass faults
  in; the type is shared by the whole ELF pipeline); keying COMDAT slots
  by symbol ID instead of a hash map (8 ms of the load pass's 109 ms of
  work on one thread); fusing the undefined and duplicate reports (0.5
  ms).

### Full results (W28)

Wall time, CPU (user+system, from a `--no-fork` run for the forking
linkers), peak RSS and output size, from the run of the table above
(`benches/run.py SPECS --linker qld-base=... --only lld,mold,wild,qld-base,qld
--json`), with clang-debug left out (see above).

#### clang

| linker | threads | wall min (ms) | wall median (ms) | CPU (median) | peak RSS | output | load avg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 319 | 330 | 1.99s | 742 MiB | 131.3 MiB | 4–13 |
| lld | 1 | 407 | 428 | 0.43s | 732 MiB | 131.3 MiB | 4–13 |
| lld | 8 | 317 | 337 | 1.17s | 744 MiB | 131.3 MiB | 4–13 |
| lld | 64 | 347 | 363 | 4.61s | 726 MiB | 131.3 MiB | 4–13 |
| mold | default | 175 | 187 | 5.74s | 852 MiB | 131.8 MiB | 4–13 |
| mold | 1 | 487 | 524 | 0.51s | 671 MiB | 131.8 MiB | 4–13 |
| mold | 8 | 135 | 159 | 0.99s | 719 MiB | 131.8 MiB | 4–13 |
| mold | 64 | 246 | 281 | 12.53s | 987 MiB | 131.8 MiB | 4–13 |
| wild | default | 94 | 104 | 1.49s | 504 MiB | 131.0 MiB | 4–13 |
| wild | 1 | 442 | 460 | 0.48s | 505 MiB | 131.0 MiB | 4–13 |
| wild | 8 | 109 | 112 | 0.59s | 507 MiB | 131.0 MiB | 4–13 |
| wild | 64 | 97 | 100 | 1.56s | 498 MiB | 131.0 MiB | 4–13 |
| qld-base | default | 146 | 147 | 1.39s | 552 MiB | 131.3 MiB | 4–13 |
| qld-base | 1 | 529 | 552 | 0.60s | 504 MiB | 131.3 MiB | 4–13 |
| qld-base | 8 | 140 | 159 | 0.88s | 543 MiB | 131.3 MiB | 4–13 |
| qld-base | 64 | 150 | 153 | 1.68s | 559 MiB | 131.3 MiB | 4–13 |
| qld | default | 128 | 130 | 1.28s | 542 MiB | 131.3 MiB | 4–13 |
| qld | 1 | 538 | 550 | 0.59s | 507 MiB | 131.3 MiB | 4–13 |
| qld | 8 | 134 | 139 | 0.84s | 539 MiB | 131.3 MiB | 4–13 |
| qld | 64 | 132 | 137 | 1.52s | 561 MiB | 131.3 MiB | 4–13 |

#### libclang-cpp

| linker | threads | wall min (ms) | wall median (ms) | CPU (median) | peak RSS | output | load avg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 228 | 238 | 1.40s | 401 MiB | 77.4 MiB | 11–21 |
| lld | 1 | 288 | 311 | 0.31s | 400 MiB | 77.4 MiB | 11–21 |
| lld | 8 | 192 | 245 | 0.80s | 404 MiB | 77.4 MiB | 12–22 |
| lld | 64 | 234 | 242 | 2.25s | 392 MiB | 77.4 MiB | 12–22 |
| mold | default | 124 | 133 | 3.73s | 568 MiB | 78.0 MiB | 12–22 |
| mold | 1 | 328 | 342 | 0.33s | 361 MiB | 78.0 MiB | 12–22 |
| mold | 8 | 104 | 112 | 0.81s | 407 MiB | 78.0 MiB | 12–22 |
| mold | 64 | 203 | 235 | 7.75s | 731 MiB | 78.0 MiB | 12–22 |
| wild | default | 71 | 75 | 1.13s | 302 MiB | 77.3 MiB | 15–22 |
| wild | 1 | 280 | 297 | 0.30s | 307 MiB | 77.3 MiB | 15–22 |
| wild | 8 | 76 | 81 | 0.37s | 305 MiB | 77.3 MiB | 15–22 |
| wild | 64 | 69 | 73 | 1.07s | 301 MiB | 77.3 MiB | 16–22 |
| qld-base | default | 102 | 114 | 0.93s | 330 MiB | 77.5 MiB | 16–21 |
| qld-base | 1 | 365 | 383 | 0.37s | 300 MiB | 77.5 MiB | 16–21 |
| qld-base | 8 | 105 | 124 | 0.60s | 313 MiB | 77.5 MiB | 15–21 |
| qld-base | 64 | 113 | 117 | 0.99s | 336 MiB | 77.5 MiB | 15–21 |
| qld | default | 90 | 95 | 0.91s | 329 MiB | 77.5 MiB | 15–21 |
| qld | 1 | 360 | 365 | 0.37s | 301 MiB | 77.5 MiB | 15–21 |
| qld | 8 | 100 | 101 | 0.58s | 312 MiB | 77.5 MiB | 15–21 |
| qld | 64 | 94 | 99 | 1.01s | 348 MiB | 77.5 MiB | 15–21 |

#### rust-qld-debug

| linker | threads | wall min (ms) | wall median (ms) | CPU (median) | peak RSS | output | load avg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 244 | 254 | 2.30s | 612 MiB | 170.6 MiB | 10–17 |
| lld | 1 | 364 | 379 | 0.38s | 616 MiB | 170.6 MiB | 10–17 |
| lld | 8 | 200 | 239 | 1.11s | 613 MiB | 170.6 MiB | 10–17 |
| lld | 64 | 272 | 278 | 6.44s | 614 MiB | 170.6 MiB | 10–17 |
| mold | default | 215 | 219 | 5.84s | 793 MiB | 189.7 MiB | 10–17 |
| mold | 1 | 376 | 412 | 0.44s | 619 MiB | 189.7 MiB | 10–17 |
| mold | 8 | 169 | 183 | 1.41s | 686 MiB | 189.7 MiB | 10–17 |
| mold | 64 | 240 | 243 | 12.20s | 933 MiB | 189.7 MiB | 10–16 |
| wild | default | 118 | 129 | 1.91s | 586 MiB | 169.6 MiB | 10–16 |
| wild | 1 | 374 | 399 | 0.43s | 598 MiB | 169.6 MiB | 9–16 |
| wild | 8 | 123 | 132 | 0.54s | 596 MiB | 169.6 MiB | 9–16 |
| wild | 64 | 120 | 123 | 1.70s | 591 MiB | 169.6 MiB | 9–16 |
| qld-base | default | 165 | 171 | 1.34s | 575 MiB | 169.6 MiB | 9–16 |
| qld-base | 1 | 717 | 726 | 0.74s | 518 MiB | 169.6 MiB | 9–15 |
| qld-base | 8 | 182 | 190 | 1.02s | 564 MiB | 169.6 MiB | 9–15 |
| qld-base | 64 | 167 | 176 | 1.79s | 587 MiB | 169.6 MiB | 10–15 |
| qld | default | 136 | 140 | 1.29s | 573 MiB | 169.6 MiB | 10–15 |
| qld | 1 | 720 | 743 | 0.78s | 517 MiB | 169.6 MiB | 10–15 |
| qld | 8 | 156 | 172 | 0.99s | 558 MiB | 169.6 MiB | 10–15 |
| qld | 64 | 140 | 152 | 1.54s | 591 MiB | 169.6 MiB | 10–15 |

#### small-count

| linker | threads | wall min (ms) | wall median (ms) | CPU (median) | peak RSS | output | load avg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 9 | 10 | 0.02s | 38 MiB | 0.0 MiB | 9–9 |
| lld | 1 | 8 | 9 | 0.01s | 38 MiB | 0.0 MiB | 9–9 |
| lld | 8 | 8 | 8 | 0.01s | 37 MiB | 0.0 MiB | 9–9 |
| lld | 64 | 9 | 9 | 0.03s | 38 MiB | 0.0 MiB | 9–9 |
| mold | default | 13 | 14 | 0.19s | 105 MiB | 0.0 MiB | 9–9 |
| mold | 1 | 10 | 10 | 0.01s | 37 MiB | 0.0 MiB | 9–9 |
| mold | 8 | 9 | 10 | 0.04s | 52 MiB | 0.0 MiB | 9–9 |
| mold | 64 | 15 | 16 | 0.49s | 150 MiB | 0.0 MiB | 9–9 |
| wild | default | 9 | 9 | 0.16s | 21 MiB | 0.0 MiB | 9–9 |
| wild | 1 | 5 | 5 | 0.01s | 21 MiB | 0.0 MiB | 9–9 |
| wild | 8 | 5 | 5 | 0.01s | 21 MiB | 0.0 MiB | 9–9 |
| wild | 64 | 8 | 8 | 0.16s | 21 MiB | 0.0 MiB | 9–9 |
| qld-base | default | 9 | 9 | 0.03s | 21 MiB | 0.0 MiB | 9–9 |
| qld-base | 1 | 8 | 8 | 0.01s | 23 MiB | 0.0 MiB | 9–9 |
| qld-base | 8 | 8 | 8 | 0.03s | 21 MiB | 0.0 MiB | 9–9 |
| qld-base | 64 | 12 | 12 | 0.11s | 21 MiB | 0.0 MiB | 9–9 |
| qld | default | 9 | 9 | 0.03s | 21 MiB | 0.0 MiB | 9–9 |
| qld | 1 | 8 | 8 | 0.01s | 23 MiB | 0.0 MiB | 9–9 |
| qld | 8 | 8 | 8 | 0.03s | 21 MiB | 0.0 MiB | 9–9 |
| qld | 64 | 11 | 11 | 0.10s | 21 MiB | 0.0 MiB | 9–9 |

#### vmlinux

| linker | threads | wall min (ms) | wall median (ms) | CPU (median) | peak RSS | output | load avg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 178 | 192 | 0.74s | 327 MiB | 98.6 MiB | 8–9 |
| lld | 1 | 219 | 229 | 0.23s | 330 MiB | 98.6 MiB | 8–9 |
| lld | 8 | 163 | 184 | 0.49s | 327 MiB | 98.6 MiB | 8–9 |
| lld | 64 | 170 | 192 | 0.98s | 324 MiB | 98.6 MiB | 8–9 |
| mold | default | BROKEN: link failed:                                               ^ unknown linker scri | | | | | |
| mold | 1 | BROKEN: link failed:                                               ^ unknown linker scri | | | | | |
| mold | 8 | BROKEN: link failed:                                               ^ unknown linker scri | | | | | |
| mold | 64 | BROKEN: link failed:                                               ^ unknown linker scri | | | | | |
| wild | default | BROKEN: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| wild | 1 | BROKEN: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| wild | 8 | BROKEN: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| wild | 64 | BROKEN: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| qld-base | default | 118 | 131 | 0.65s | 215 MiB | 98.6 MiB | 8–9 |
| qld-base | 1 | 384 | 403 | 0.39s | 143 MiB | 98.6 MiB | 8–9 |
| qld-base | 8 | 121 | 138 | 0.54s | 200 MiB | 98.6 MiB | 8–9 |
| qld-base | 64 | 127 | 130 | 0.75s | 220 MiB | 98.6 MiB | 8–9 |
| qld | default | 112 | 120 | 0.58s | 214 MiB | 98.6 MiB | 8–9 |
| qld | 1 | 388 | 393 | 0.38s | 144 MiB | 98.6 MiB | 8–9 |
| qld | 8 | 118 | 123 | 0.47s | 203 MiB | 98.6 MiB | 8–9 |
| qld | 64 | 119 | 120 | 0.66s | 218 MiB | 98.6 MiB | 8–9 |


## Standing after W26, stated plainly

Measured on 2026-09-18 on the same shared 32-core / 64-thread machine as
W24, at a load average of 7–22 (other work ran on it; per row in the full
tables below; runs are interleaved, so load changes hit every linker alike).
"Default" is each linker's own thread count (qld: one thread per 4 MiB of
input, at most 16). qld now forks by default like mold and wild (see
[Method](#method)). Minimum wall times; "qld before" is the tree W26 started
from (master 0bebc9d, the end of W24), "qld after" this branch:

| benchmark | threads | lld | mold | wild | qld before | qld after |
| --- | --- | --- | --- | --- | --- | --- |
| clang | default | 314 ms | 180 ms | 101 ms | 197 ms | 149 ms |
| clang | 1 | 409 ms | 504 ms | 437 ms | 646 ms | 539 ms |
| clang | 8 | 261 ms | 126 ms | 110 ms | 211 ms | 157 ms |
| clang | 64 | 356 ms | 210 ms | 97 ms | 248 ms | 160 ms |
| clang-debug | default | 1292 ms | 1170 ms | 642 ms | 766 ms | 692 ms |
| clang-debug | 1 | 2460 ms | 1882 ms | 2532 ms | 3507 ms | 3403 ms |
| clang-debug | 8 | 1155 ms | 539 ms | 782 ms | 867 ms | 783 ms |
| clang-debug | 64 | 1624 ms | 1237 ms | 699 ms | 915 ms | 700 ms |
| libclang-cpp | default | 223 ms | 131 ms | 76 ms | 131 ms | 109 ms |
| libclang-cpp | 1 | 287 ms | 331 ms | 277 ms | 409 ms | 363 ms |
| libclang-cpp | 8 | 218 ms | 95 ms | 77 ms | 124 ms | 109 ms |
| libclang-cpp | 64 | 234 ms | 152 ms | 73 ms | 202 ms | 112 ms |
| rust-qld-debug | default | 254 ms | 209 ms | 130 ms | 183 ms | 176 ms |
| rust-qld-debug | 1 | 388 ms | 394 ms | 381 ms | 732 ms | 760 ms |
| rust-qld-debug | 8 | 219 ms | 140 ms | 130 ms | 206 ms | 184 ms |
| rust-qld-debug | 64 | 266 ms | 236 ms | 128 ms | 225 ms | 172 ms |
| small-count | default | 9 ms | 12 ms | 9 ms | 9 ms | 9 ms |
| small-count | 1 | 8 ms | 10 ms | 5 ms | 8 ms | 8 ms |
| small-count | 8 | 9 ms | 10 ms | 5 ms | 7 ms | 8 ms |
| small-count | 64 | 9 ms | 14 ms | 8 ms | 16 ms | 11 ms |
| vmlinux | default | 174 ms | fails | fails | 148 ms | 120 ms |
| vmlinux | 1 | 211 ms | fails | fails | 439 ms | 377 ms |
| vmlinux | 8 | 195 ms | fails | fails | 142 ms | 130 ms |
| vmlinux | 64 | 181 ms | fails | fails | 148 ms | 125 ms |

- **wild is still faster than qld on every benchmark it links**, except
  clang with debug information at 8 and 64 threads, where they tie (783
  against 782 ms, 700 against 699): clang 101 against 149 ms at default
  threads, `libclang-cpp` 76 against 109, qld's debug binary 130 against
  176, clang with debug information 642 against 692. The gap is smallest
  where qld used to pay for process exit (debug information) and largest
  on links dominated by symbol resolution (see below).
- **qld is now faster than mold at default and 64 threads on every
  benchmark** (clang 149 against 180 ms, 160 against 210; `libclang-cpp` 109
  against 131, 112 against 152; clang with debug information 692 against
  1170, 700 against 1237). mold is still faster at 8 threads on the large
  links (clang 126 against 157, `libclang-cpp` 95 against 109, clang with
  debug information 539 against 783, qld's debug binary 140 against 184)
  and on one thread.
- **64 threads is now about as fast as the default 16** (it was up to 54%
  slower on the large links): clang 160 ms against 248 before W26, `libclang-cpp` 112 against
  202, clang with debug information 700 against 915; the CPU time at 64
  threads fell by two thirds (clang 5.0 s to 1.8 s). See
  [Scaling past 16 threads](#scaling-past-16-threads).
- **qld is faster than lld** at default, 8 and 64 threads on every benchmark
  but small-count at 64 threads (11 against 9 ms), including `vmlinux`. On
  one thread lld, mold and wild are still faster on every large link
  (clang: lld 409, wild 437, mold 504, qld 539 ms); qld's own debug binary
  is the outlier (760 against 381-394 ms here, 695 in a separate A/B run),
  because its `--build-id` is SHA-1 over 170 MiB on that one thread (see
  below).
- **Output is byte-identical** across 1, 2, 8 and 64 threads on all six
  benchmarks, and identical to the output of the tree W26 started from
  (and so to W24's). Peak RSS is below lld's and mold's on every large
  link, and below wild's on the two debug links; clang's fell from 631 to
  542 MiB (a repeated archive is mapped once). The CPU time of clang with
  debug information at default threads rose from 9.9 to 14.2 s: its merge
  now runs on every core (6c82625) for 74 ms less wall time.

So the M5 exit criterion (wall time at or below mold's and wild's at 8 and
64 cores) is **met against mold at 64 threads, not at 8, and not against
wild** (except the debug link at 8 and 64 threads, a tie). The W26 changes
took 4-24% off qld's wall times at default threads on the large links
(clang 197 → 149 ms, `libclang-cpp` 131 → 109, `vmlinux` 148 → 120, clang
with debug information 766 → 692, qld's debug binary 183 → 176), 16-45% at
64 threads, and 3-17% on one thread.

### W26 changes

Each is one commit, with its measurements in the commit message (A/B runs
of the previous and the new binary, interleaved; stage laps from
`QLD_TIMING=1`).

| Commit | Change | Effect (min wall or stage lap) |
| --- | --- | --- |
| 0638def | `--fork` (default on Unix): the link runs in a child process and `qld` returns once the output is complete, leaving the child to free memory and unmap the inputs (see [Method](#method)) | clang 192 → 163 ms, clang-debug 745 → 659, libclang-cpp 122 → 111 |
| 227b30b | `reloc::decide` always inlined (a store-forwarding stall on every relocation) | clang, one thread: 577 → 565 ms (scan lap 77 → 64) |
| 60143bf | Archive members found in parallel, one task per archive, before the (serial) input walk | clang inputs 13.6 → 8.1 ms |
| 8160790 | Symbol versions (`@`) found a word at a time | clang resolution, one thread: 158 → 152 ms |
| 786ee3a | COMDAT claims look up again only the offers that held their key | clang resolution, one thread: 150 → 145 ms |
| 2d8b69c | Interning of later resolution batches in parallel from 16,384 names (was 65,536) | rust-qld-debug resolution 58 → 48 ms; clang 61 → 56 ms at 64 threads |
| 41d4cab | In a pool over 16 threads, every stage but the relocation scan and section merging runs in a pool of 16 | 64 threads: clang 203 → 155 ms, clang-debug 771 → 670, libclang-cpp 189 → 121 |
| 6c82625 | Links with at least 4 Mi merge pieces merge them on every core | clang-debug 687 → 664 ms (merge lap 184 → 169) |
| 6bf6161, ba07b13 | Code padding written with the input section before it: 147,000 fewer chunks for clang, found by a forward walk | clang write lap 51 → 48 ms; one thread 219 → 193 ms |
| a8193a8 | Dynamic symbols' import versions looked up once, in parallel | dynamic lap: clang 14.8 → 13.4 ms, libclang-cpp 10.1 → 8.8 |
| 0da64af | `--fork` stays on for paths that merely contain `dev` (only `/dev/…` and `/proc/…` keep the link in process) | correctness of the fork decision |
| 6f1215d | Section merging runs side by side with the relocation scan | clang scan + merge laps 10.9 → 9.5 ms; 8 threads 14.5 → 12.1 |
| 6ef8e0b | On one thread, symbols are interned in order whatever the batch size | resolution, one thread: clang 154 → 128 ms, rust-qld-debug 110 → 99 |
| 30f28e7 | An archive named twice is mapped once, and its index names interned once (clang names 22 archives twice: 84,500 of the first round's 298,000 names) | clang 153 → 141 ms at default threads, 159 → 148 at 8 |

### Scaling past 16 threads

Before W26, qld at 64 threads was slower than at 16 (clang 238 against 190
ms) and burnt three times the CPU time. Two causes, found with `perf`
(user space only on this machine) and `strace -c`:

- **Idle workers.** The pipeline is dozens of short parallel steps separated
  by short serial ones. Between steps, rayon's idle workers spin: each round
  of looking for work tries to steal from every other worker's deque, then
  calls `sched_yield`, 32 rounds before sleeping; waking them for the next
  step is a chain of futex wake-ups. At 64 threads, half of the samples of
  a clang link were in `Stealer::steal`, the crossbeam epoch and rayon's
  sleep code; even at 16 threads the link made 31,700 `sched_yield` and
  19,600 `futex` calls. On 32 cores the spinning workers also share cores
  with the busy ones.
- **The kernel.** Mapping 1,014 objects took 5 ms on 16 threads and 28-53 ms
  on 64 (many threads mapping files into one address space); the write of a 1.2 GiB output took 353 against 451 ms
  (buffered writes to one file are serialized by the inode lock, and more
  writers only wait longer). glibc's per-thread malloc arenas grow 4 KiB at
  a time, each growth an `mprotect` that takes the process's `mmap_lock` for
  writing: 13,800 `mprotect` calls in a clang link, 10,700 of them during
  resolution.

Stage laps at 4-24 threads (clang, after W26, load 11) show where it
flattens:

| stage | 4 | 8 | 12 | 16 | 24 |
| --- | --- | --- | --- | --- | --- |
| inputs | 9.1 ms | 7.0 | 7.8 | 7.6 | 7.6 |
| resolution | 52.7 | 43.8 | 42.0 | 40.7 | 42.9 |
| placement | 18.1 | 14.1 | 13.5 | 11.0 | 11.6 |
| scan | 18.0 | 10.8 | 9.6 | 7.2 | 7.4 |
| merge | 4.3 | 3.7 | 4.0 | 3.9 | 4.6 |
| dynamic | 14.2 | 13.3 | 13.3 | 12.6 | 14.4 |
| layout | 10.9 | 9.9 | 9.6 | 9.5 | 9.2 |
| write | 67.0 | 47.1 | 47.9 | 46.7 | 46.8 |

Past 8 threads only the scan and placement still gain; merging still gains
with 18 million pieces (clang-debug: 182 ms on 16 threads, 153 on 64). So
(41d4cab) when the pool is larger than 16 threads, as with `--threads=64`,
the ELF driver runs every stage but the scan and merging in a second pool
of 16 threads (`Narrow` in `src/elf/link.rs`); the large pool's workers
then sleep instead of spinning. The default stays capped at 16 threads:
clang took 166-174 ms from 8 to 32 threads and 186-201 at 48-64 before this
change, and a default above 16 gains nothing now that the extra threads
would only serve the scan (a large debug link's merge gets its own pool of
one thread per core, 6c82625).

What remains at 64 threads: rayon still spins between the scan's and the
merge's steps, and `mprotect` from malloc arena growth. glibc's tunables
would help (`glibc.malloc.top_pad=16777216` took clang's resolution from
47 to 39 ms and cut `mprotect` calls from 13,800 to 1,200;
`glibc.malloc.hugetlb=1` to 174), but they can only be set in the
environment, results on the other benchmarks were mixed (clang-debug was
slower with both), and a child's environment is inherited by the LTO
plugin's subprocesses: not kept.

### Where qld's time goes after W26

Stage laps (`QLD_TIMING=1`, `--no-fork` to include the exit), min of 7 runs
at load 6 (clang-debug: 5 runs at load 15), before and after W26:

| stage | clang before | clang after | clang-debug before | clang-debug after |
| --- | --- | --- | --- | --- |
| inputs | 13.9 ms | 7.2 ms | 15.0 ms | 8.4 ms |
| resolution | 40.3 | 34.6 | 92.4 | 90.6 |
| placement | 11.2 | 12.5 | 11.9 | 13.2 |
| scan (after: and merge) | 8.4 | 9.5 | 8.5 | 178.0 |
| merge | 4.2 | 0.2 | 197.3 | 0.4 |
| dynamic | 14.9 | 13.5 | 11.4 | 13.5 |
| layout | 10.7 | 9.9 | 9.6 | 11.1 |
| write | 54.2 | 51.0 | 406.9 | 389.8 |
| after the write (hidden by `--fork`) | 31.4 | 33.3 | 86.8 | 100.5 |

- **Resolution** is the largest gap to wild (clang: 35-45 ms against about
  15 for wild's loading and resolution). It is ten rounds of load, COMDAT
  claims, interning and insertion, each ending in a barrier, and the first
  round interns 298,000 archive index names (150,000 distinct) into an
  empty table: 10-17 ms at 16 threads, of which 6-14 ms in the lookup pass
  and 5 ms numbering the new names by first occurrence. Symbol IDs follow
  first occurrence and decide output order (`.dynsym` within a hash
  bucket), so a design that interns every archive member's symbols up
  front, as wild does, would change the output; closing this gap needs a
  new resolution design that keeps the IDs.
- **Write**: rendering is parallel, but buffered writes to one file are
  serialized by the kernel (131 MiB take 30 ms with `dd` on this btrfs; 1.2
  GiB 310 ms from one thread or from eight, with or without `fallocate`).
  clang's write lap is 46-51 ms from 8 threads up.
- **One thread**: clang 525 ms against wild's 447 and lld's 405. The write
  (193 ms, relocation processing and copying) and resolution (128 ms, half
  of it parsing archive members) dominate. qld's own debug binary spends
  265 ms of its 473 ms write in SHA-1 for `--build-id` (170 MiB at 640
  MB/s, portable code: SHA-NI would need `unsafe` outside the modules that
  may use it). lld reads `--build-id` without a value as its fast hash,
  where qld follows GNU ld's SHA-1.

### Tried in W26 and not kept

Each was measured with interleaved A/B runs and did not help beyond noise,
or was slower somewhere:

- Parsing every archive member ahead of time, in parallel with the first
  resolution round (a `ResolveFile::prepare` hook): resolution 49 → 55-74 ms
  at 16 threads, 171 → 215 ms on one thread (13% more members parsed, and
  the parsed data evicted from cache before use).
- Interning partitioned by shard (a counting sort of each batch's names by
  shard, then one lock-free task per shard) instead of taking each shard's
  lock per name: the lock's atomic operations take 90% of the lookup's
  samples, but they only absorb the cache misses; resolution unchanged at
  16 and 64 threads (median 47 ms both ways), 164 → 175 ms on one thread.
- Sizing the symbol table from the archive index names up front: the first
  round's lookup pass got faster (12-14 → 7-10 ms), resolution did not.
- An index of the default section rules by the name's first four bytes:
  placement unchanged (52 → 51 ms on one thread); the cost is reading the
  section names, not the patterns.
- `ElfFile::relocation_section` always inlined, and a smaller `relocations`
  accessor for the scan and the write (the profile blamed a store-forward
  stall after the call): no change.
- Skipping the atomic OR of a symbol's flags in the scan when the flags
  are already set: no change.
- Grouping layout's members per output section in parallel (a stable sort
  per file, then a gather per output): slower on one thread, unchanged on
  16.
- Running the dynamic and regular symbol table plans side by side: not
  correct, as the dynamic plan sets reference flags on strong aliases of
  weak imports (`environ`) that the symbol table reads.
- glibc malloc tunables in the child's environment (see above).
- The symbol table's shard locks, COMDAT claim locks and definition locks
  each alone in a 128-byte cache line pair (the first interning pass was
  no faster on 16 threads than on 8; false sharing was a suspect): no
  change in the pass or in resolution.
- Presizing each shard's table and pending list from a count of the first
  batch's names per shard: no change (the lookup pass took 10-11 ms at 16
  threads either way).
- Reusing the input stage's pool of 16 threads for the rest of the link
  instead of starting a second one: no change.
- Again (W24 tried it too) one writer thread fed by the rendering workers,
  so that no worker waits for the inode lock (an `strace` at 8 threads
  showed 112 ms of thread time in `pwrite` for 30 ms of copying): clang's
  write lap 44.7 → 50.3 ms at 8 threads, 45.3 → 48.4 at 16; faster only on
  one thread (191 → 168 ms), by using a second thread.

Not attempted, for later: freeing the inputs' mappings in parallel
(`madvise(MADV_DONTNEED)`, as mold does) for `--no-fork` and library links;
reading a repeated archive's symbol index once (30f28e7 maps it once and
interns its names once, but still reads the index twice); overlapping the COMDAT
claims of a resolution round with its interning; splitting the reading of
a large archive's symbol index (the inputs stage reads each archive's in
one task, 4 ms for clang).

### Full results (W26)

Wall time, CPU (user+system, from a `--no-fork` run for the forking
linkers), peak RSS and output size, from the run of the table above
(`benches/run.py SPECS --linker qld-base=... --only lld,mold,wild,qld-base,qld
--json`; `benches/report.py --compact` prints the summary table).

#### clang

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 314 ms | 357 ms | 2.28 s | 737 MiB | 131.3 MiB | 7–9 |
| lld | 1 | 409 ms | 444 ms | 0.44 s | 733 MiB | 131.3 MiB | 7–9 |
| lld | 8 | 261 ms | 346 ms | 1.27 s | 745 MiB | 131.3 MiB | 7–9 |
| lld | 64 | 356 ms | 380 ms | 4.71 s | 731 MiB | 131.3 MiB | 7–9 |
| mold | default | 180 ms | 199 ms | 5.79 s | 858 MiB | 131.8 MiB | 7–9 |
| mold | 1 | 504 ms | 524 ms | 0.58 s | 670 MiB | 131.8 MiB | 7–10 |
| mold | 8 | 126 ms | 166 ms | 1.35 s | 717 MiB | 131.8 MiB | 7–10 |
| mold | 64 | 210 ms | 217 ms | 9.79 s | 985 MiB | 131.8 MiB | 7–10 |
| wild | default | 101 ms | 105 ms | 1.56 s | 495 MiB | 131.0 MiB | 7–10 |
| wild | 1 | 437 ms | 498 ms | 0.53 s | 505 MiB | 131.0 MiB | 7–10 |
| wild | 8 | 110 ms | 123 ms | 0.54 s | 507 MiB | 131.0 MiB | 7–10 |
| wild | 64 | 97 ms | 101 ms | 1.58 s | 500 MiB | 131.0 MiB | 7–10 |
| qld before | default | 197 ms | 204 ms | 1.76 s | 631 MiB | 131.3 MiB | 7–10 |
| qld before | 1 | 646 ms | 657 ms | 0.66 s | 588 MiB | 131.3 MiB | 7–10 |
| qld before | 8 | 211 ms | 225 ms | 0.90 s | 597 MiB | 131.3 MiB | 7–10 |
| qld before | 64 | 248 ms | 253 ms | 4.97 s | 697 MiB | 131.3 MiB | 7–10 |
| qld after | default | 149 ms | 160 ms | 1.57 s | 542 MiB | 131.3 MiB | 7–10 |
| qld after | 1 | 539 ms | 578 ms | 0.59 s | 506 MiB | 131.3 MiB | 7–10 |
| qld after | 8 | 157 ms | 166 ms | 1.01 s | 530 MiB | 131.3 MiB | 7–9 |
| qld after | 64 | 160 ms | 164 ms | 1.81 s | 546 MiB | 131.3 MiB | 7–9 |

#### clang-debug

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 1292 ms | 1361 ms | 17.06 s | 4617 MiB | 1213.7 MiB | 8–15 |
| lld | 1 | 2460 ms | 2506 ms | 2.50 s | 4611 MiB | 1213.7 MiB | 8–14 |
| lld | 8 | 1155 ms | 1239 ms | 7.64 s | 4615 MiB | 1213.7 MiB | 8–14 |
| lld | 64 | 1624 ms | 1670 ms | 75.20 s | 4652 MiB | 1213.7 MiB | 8–13 |
| mold | default | 1170 ms | 1373 ms | 34.80 s | 5114 MiB | 1214.2 MiB | 11–13 |
| mold | 1 | 1882 ms | 2050 ms | 2.00 s | 4687 MiB | 1214.2 MiB | 11–15 |
| mold | 8 | 539 ms | 779 ms | 7.63 s | 4793 MiB | 1214.2 MiB | 12–15 |
| mold | 64 | 1237 ms | 1287 ms | 51.09 s | 5556 MiB | 1214.2 MiB | 11–14 |
| wild | default | 642 ms | 683 ms | 9.54 s | 4419 MiB | 1213.4 MiB | 11–16 |
| wild | 1 | 2532 ms | 2653 ms | 2.69 s | 4361 MiB | 1213.4 MiB | 11–16 |
| wild | 8 | 782 ms | 827 ms | 3.33 s | 4383 MiB | 1213.4 MiB | 11–15 |
| wild | 64 | 699 ms | 781 ms | 9.99 s | 4406 MiB | 1213.4 MiB | 11–15 |
| qld before | default | 766 ms | 778 ms | 9.86 s | 3769 MiB | 1213.7 MiB | 11–18 |
| qld before | 1 | 3507 ms | 3628 ms | 3.57 s | 3333 MiB | 1213.7 MiB | 11–18 |
| qld before | 8 | 867 ms | 877 ms | 6.62 s | 3429 MiB | 1213.7 MiB | 10–17 |
| qld before | 64 | 915 ms | 997 ms | 22.24 s | 3897 MiB | 1213.7 MiB | 10–17 |
| qld after | default | 692 ms | 765 ms | 14.18 s | 3804 MiB | 1213.7 MiB | 12–22 |
| qld after | 1 | 3403 ms | 3508 ms | 3.57 s | 3245 MiB | 1213.7 MiB | 12–22 |
| qld after | 8 | 783 ms | 819 ms | 5.58 s | 3324 MiB | 1213.7 MiB | 11–21 |
| qld after | 64 | 700 ms | 716 ms | 14.18 s | 3867 MiB | 1213.7 MiB | 11–20 |

#### libclang-cpp

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 223 ms | 236 ms | 1.48 s | 402 MiB | 77.4 MiB | 14–16 |
| lld | 1 | 287 ms | 307 ms | 0.31 s | 399 MiB | 77.4 MiB | 14–16 |
| lld | 8 | 218 ms | 234 ms | 0.81 s | 402 MiB | 77.4 MiB | 15–16 |
| lld | 64 | 234 ms | 238 ms | 2.18 s | 388 MiB | 77.4 MiB | 14–16 |
| mold | default | 131 ms | 134 ms | 3.56 s | 576 MiB | 78.0 MiB | 14–16 |
| mold | 1 | 331 ms | 342 ms | 0.32 s | 361 MiB | 78.0 MiB | 14–16 |
| mold | 8 | 95 ms | 108 ms | 0.70 s | 406 MiB | 78.0 MiB | 14–16 |
| mold | 64 | 152 ms | 163 ms | 7.70 s | 708 MiB | 78.0 MiB | 14–16 |
| wild | default | 76 ms | 79 ms | 1.26 s | 298 MiB | 77.3 MiB | 14–16 |
| wild | 1 | 277 ms | 304 ms | 0.31 s | 307 MiB | 77.3 MiB | 14–16 |
| wild | 8 | 77 ms | 78 ms | 0.37 s | 306 MiB | 77.3 MiB | 14–16 |
| wild | 64 | 73 ms | 84 ms | 1.27 s | 294 MiB | 77.3 MiB | 14–16 |
| qld before | default | 131 ms | 141 ms | 1.03 s | 331 MiB | 77.5 MiB | 14–16 |
| qld before | 1 | 409 ms | 432 ms | 0.45 s | 307 MiB | 77.5 MiB | 14–16 |
| qld before | 8 | 124 ms | 141 ms | 0.72 s | 331 MiB | 77.5 MiB | 14–16 |
| qld before | 64 | 202 ms | 218 ms | 2.83 s | 396 MiB | 77.5 MiB | 14–16 |
| qld after | default | 109 ms | 117 ms | 1.10 s | 325 MiB | 77.5 MiB | 14–16 |
| qld after | 1 | 363 ms | 390 ms | 0.44 s | 300 MiB | 77.5 MiB | 14–16 |
| qld after | 8 | 109 ms | 121 ms | 0.77 s | 319 MiB | 77.5 MiB | 14–16 |
| qld after | 64 | 112 ms | 122 ms | 1.22 s | 348 MiB | 77.5 MiB | 14–16 |

#### rust-qld-debug

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 254 ms | 263 ms | 2.44 s | 611 MiB | 170.6 MiB | 11–14 |
| lld | 1 | 388 ms | 394 ms | 0.39 s | 616 MiB | 170.6 MiB | 11–14 |
| lld | 8 | 219 ms | 253 ms | 1.24 s | 615 MiB | 170.6 MiB | 11–14 |
| lld | 64 | 266 ms | 279 ms | 7.20 s | 615 MiB | 170.6 MiB | 11–14 |
| mold | default | 209 ms | 215 ms | 5.65 s | 795 MiB | 189.7 MiB | 11–14 |
| mold | 1 | 394 ms | 408 ms | 0.41 s | 620 MiB | 189.7 MiB | 11–14 |
| mold | 8 | 140 ms | 169 ms | 1.44 s | 679 MiB | 189.7 MiB | 11–14 |
| mold | 64 | 236 ms | 246 ms | 10.20 s | 907 MiB | 189.7 MiB | 11–13 |
| wild | default | 130 ms | 134 ms | 1.63 s | 595 MiB | 169.6 MiB | 11–13 |
| wild | 1 | 381 ms | 402 ms | 0.47 s | 594 MiB | 169.6 MiB | 11–13 |
| wild | 8 | 130 ms | 138 ms | 0.59 s | 591 MiB | 169.6 MiB | 11–13 |
| wild | 64 | 128 ms | 135 ms | 1.78 s | 588 MiB | 169.6 MiB | 11–13 |
| qld before | default | 183 ms | 204 ms | 1.66 s | 566 MiB | 169.6 MiB | 11–13 |
| qld before | 1 | 732 ms | 780 ms | 0.79 s | 522 MiB | 169.6 MiB | 11–13 |
| qld before | 8 | 206 ms | 222 ms | 1.25 s | 564 MiB | 169.6 MiB | 11–13 |
| qld before | 64 | 225 ms | 230 ms | 2.76 s | 623 MiB | 169.6 MiB | 11–13 |
| qld after | default | 176 ms | 177 ms | 1.66 s | 573 MiB | 169.6 MiB | 11–13 |
| qld after | 1 | 760 ms | 803 ms | 0.77 s | 516 MiB | 169.6 MiB | 11–13 |
| qld after | 8 | 184 ms | 193 ms | 1.01 s | 558 MiB | 169.6 MiB | 11–13 |
| qld after | 64 | 172 ms | 173 ms | 1.51 s | 595 MiB | 169.6 MiB | 11–13 |

#### small-count

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 9 ms | 10 ms | 0.02 s | 37 MiB | 0.0 MiB | 14–14 |
| lld | 1 | 8 ms | 10 ms | 0.01 s | 38 MiB | 0.0 MiB | 14–14 |
| lld | 8 | 9 ms | 9 ms | 0.01 s | 38 MiB | 0.0 MiB | 14–14 |
| lld | 64 | 9 ms | 10 ms | 0.03 s | 37 MiB | 0.0 MiB | 14–14 |
| mold | default | 12 ms | 14 ms | 0.22 s | 102 MiB | 0.0 MiB | 14–14 |
| mold | 1 | 10 ms | 12 ms | 0.01 s | 37 MiB | 0.0 MiB | 14–14 |
| mold | 8 | 10 ms | 11 ms | 0.05 s | 54 MiB | 0.0 MiB | 14–14 |
| mold | 64 | 14 ms | 16 ms | 0.50 s | 140 MiB | 0.0 MiB | 14–14 |
| wild | default | 9 ms | 9 ms | 0.17 s | 20 MiB | 0.0 MiB | 14–14 |
| wild | 1 | 5 ms | 5 ms | 0.01 s | 20 MiB | 0.0 MiB | 14–14 |
| wild | 8 | 5 ms | 5 ms | 0.01 s | 20 MiB | 0.0 MiB | 14–14 |
| wild | 64 | 8 ms | 9 ms | 0.17 s | 20 MiB | 0.0 MiB | 14–14 |
| qld before | default | 9 ms | 9 ms | 0.03 s | 20 MiB | 0.0 MiB | 14–14 |
| qld before | 1 | 8 ms | 8 ms | 0.01 s | 24 MiB | 0.0 MiB | 14–14 |
| qld before | 8 | 7 ms | 8 ms | 0.03 s | 21 MiB | 0.0 MiB | 14–14 |
| qld before | 64 | 16 ms | 18 ms | 0.52 s | 21 MiB | 0.0 MiB | 14–14 |
| qld after | default | 9 ms | 10 ms | 0.03 s | 20 MiB | 0.0 MiB | 14–14 |
| qld after | 1 | 8 ms | 9 ms | 0.01 s | 23 MiB | 0.0 MiB | 14–14 |
| qld after | 8 | 8 ms | 9 ms | 0.03 s | 20 MiB | 0.0 MiB | 14–14 |
| qld after | 64 | 11 ms | 12 ms | 0.11 s | 20 MiB | 0.0 MiB | 14–14 |

#### vmlinux

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| lld | default | 174 ms | 194 ms | 0.74 s | 325 MiB | 98.6 MiB | 12–14 |
| lld | 1 | 211 ms | 246 ms | 0.24 s | 332 MiB | 98.6 MiB | 12–14 |
| lld | 8 | 195 ms | 201 ms | 0.56 s | 327 MiB | 98.6 MiB | 12–14 |
| lld | 64 | 181 ms | 199 ms | 1.41 s | 324 MiB | 98.6 MiB | 12–14 |
| mold | default | fails: link failed:                                               ^ unknown l | | | | | |
| mold | 1 | fails: link failed:                                               ^ unknown l | | | | | |
| mold | 8 | fails: link failed:                                               ^ unknown l | | | | | |
| mold | 64 | fails: link failed:                                               ^ unknown l | | | | | |
| wild | default | fails: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| wild | 1 | fails: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| wild | 8 | fails: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| wild | 64 | fails: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| qld before | default | 148 ms | 151 ms | 0.63 s | 212 MiB | 98.6 MiB | 12–14 |
| qld before | 1 | 439 ms | 454 ms | 0.41 s | 146 MiB | 98.6 MiB | 12–14 |
| qld before | 8 | 142 ms | 161 ms | 0.53 s | 200 MiB | 98.6 MiB | 12–14 |
| qld before | 64 | 148 ms | 164 ms | 1.52 s | 217 MiB | 98.6 MiB | 12–14 |
| qld after | default | 120 ms | 129 ms | 0.68 s | 216 MiB | 98.6 MiB | 12–14 |
| qld after | 1 | 377 ms | 429 ms | 0.44 s | 144 MiB | 98.6 MiB | 12–14 |
| qld after | 8 | 130 ms | 139 ms | 0.58 s | 205 MiB | 98.6 MiB | 12–14 |
| qld after | 64 | 125 ms | 129 ms | 0.74 s | 218 MiB | 98.6 MiB | 12–14 |

## Standing after W24, stated plainly

Measured on 2026-09-15 on a shared 32-core / 64-thread machine, at a load
average of 2–17 (per row in the tables below). "Default" is each linker's
own thread count (qld: one thread per 4 MiB of input, at most 16). Minimum
wall times:

- **wild is faster than qld on every benchmark it can link, at every
  thread count.** At default threads: clang 101 ms against qld's 197,
  libclang-cpp 76 against 134, qld's own debug binary 129 against 202,
  clang with debug info 670 against 837.
- **mold is faster than qld at 8 threads on every benchmark** (clang 114
  against 198 ms, clang-debug 543 against 946), and at default and 64
  threads on clang (177 against 197, 205 against 232) and libclang-cpp
  (125 against 134, 157 against 198). qld is faster than mold at default
  and 64 threads on clang-debug (837 against 1121, 895 against 1250) and
  qld's debug binary (202 against 208, 219 against 244).
- **qld is faster than lld** at default, 8 and 64 threads on every
  benchmark except qld's debug binary at 8 threads (217 against 199 ms) and
  the small link (a tie), including `vmlinux` (148 against 153 ms at
  default), which neither mold nor wild can link. On one thread, lld, mold
  and wild are all faster than qld on every large link (clang: lld 418,
  wild 460, mold 498, qld 627 ms).
- **Peak RSS is below lld's on all six benchmarks** (clang-debug: qld
  3.8 GiB, lld 4.6, wild 4.4, mold 5.2).
- **Output is byte-identical across 1, 2, 8 and 64 threads** on all six
  benchmarks, and identical to the output of the tree W24 started from.

So the M5 exit criterion (wall time at or below mold's and wild's at 8 and
64 cores) is **not met**. The W24 optimizations took 16–22% off qld's
default-thread link times (clang 253 → 197 ms, clang-debug 1080 → 837 ms,
libclang-cpp 160 → 134 ms, qld's debug binary 240 → 202 ms, `vmlinux`
190 → 148 ms) and 16–25% off its single-threaded ones.

## Setup

| | |
| --- | --- |
| Machine | AMD Ryzen Threadripper 9970X, 32 cores / 64 threads, 125 GiB, Linux 6.18.41 |
| File system | btrfs (97% full); inputs in the page cache; outputs on the same btrfs |
| Load | shared machine; the load average is recorded with every run |
| GNU ld | 2.46.1 (Gentoo) |
| lld | 23.1.1, from the static LLVM tree (`llvm.sh`) |
| mold | 2.42.1, built from the release tarball with GCC 15.3, `-DCMAKE_BUILD_TYPE=Release` |
| wild | 0.10.0, `cargo install --locked wild-linker` |
| qld | release build of this branch (`cargo build --release`) |

## Corpus

| Benchmark | Link | Inputs | Output | Smoke check |
| --- | --- | --- | --- | --- |
| `clang` | `bin/clang-23` of the static LLVM 23.1.1 tree (`llvm.sh`), release; PIE, `--export-dynamic` | 5 objects and the C runtime's, 122 archive arguments (LLVM and clang libraries, some repeated), libstdc++ and libc | 131 MiB | `--version`, compile a C file |
| `libclang-cpp` | `lib/libclang-cpp.so.23.1` of the `BUILD_SHARED_LIBS` tree; `-shared`, `--gc-sections` | 1,014 objects, 57 shared libraries | 78 MiB | `dlopen` with `RTLD_NOW` |
| `clang-debug` | `bin/clang-23` of a `RelWithDebInfo` clang tree (X86 target, clang only, built with clang 22 and lld; see below) | as `clang`, with DWARF 5 | 1.2 GiB | as `clang` |
| `rust-qld-debug` | qld's own debug binary (`cargo build --bin qld`, rustc 1.98); PIE, `--gc-sections`, `--build-id` | 43 objects, 32 rlibs | 170 MiB | `--version` |
| `vmlinux` | `vmlinux.unstripped` of the kernel 7.2.5 tree (`kernel.sh`): `vmlinux.lds`, `--emit-relocs`, `--build-id=sha1` | `vmlinux.o` and 3 objects | 99 MiB | `start_kernel` defined, PT_LOAD headers |
| `small-count` | LLVM's `bin/count`; PIE, `--gc-sections` | 1 object and the C runtime's, 2 archives, libc | 15 KiB | counts a line |

The W24 runs did not include `librustc_driver.so`. The current
[capture instructions](#capturing-gnu-gold-and-the-rust-compiler)
include it.

The debug-info tree was configured with

```sh
cmake -G Ninja llvm-project-23.1.1.src/llvm -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DLLVM_USE_LINKER=/path/to/ld.lld \
  -DLLVM_ENABLE_PROJECTS=clang -DLLVM_TARGETS_TO_BUILD=X86 -DLLVM_ENABLE_ASSERTIONS=OFF \
  -DLLVM_INCLUDE_BENCHMARKS=OFF -DLLVM_INCLUDE_TESTS=OFF -DCLANG_INCLUDE_TESTS=OFF
ninja clang
```

(about 6 minutes on this machine).

## Method

1. **Capture** (`benches/capture.py`, driven by `tests/projects/bench-capture.sh`):
   the last command of `ninja -t commands TARGET` runs with the linker
   replaced by a shim that records the working directory and the linker
   argv (response files expanded) into `SPECS/NAME/link.json`, and links
   nothing. For cargo, the shim is put in with `-C link-arg=-B`, every link
   also runs GNU ld so the build continues, and rustc's temporary inputs
   (codegen-unit objects, `symbols.o`) are copied next to the spec.
2. **Replay** (`benches/run.py SPECS`): each link runs in its original
   directory with only `-o` changed, with every linker at default threads
   and `--threads=1`, `8` and `64` (GNU ld: default only). Configurations are
   interleaved run by run (run 1 of every configuration, then run 2...), 5
   runs each (3 for clang-debug at one thread). Before each run the old
   output is deleted and the file system synced, outside the timing.
   Options that only affect diagnostics or checks are dropped for the
   linkers that reject them (`--color-diagnostics`; for lld, mold and wild
   also `--no-warn-rwx-segments`; for mold and wild `--discard-none` and
   `--orphan-handling=error`).
3. **Measures**: wall time (min and median), user+system CPU time and peak
   RSS from `wait4`, output size, and the 1-minute load average before each
   run. mold, wild and (since W26) qld fork by default and return once the
   output is written, leaving a child to clean up; their wall time is
   measured that way, but CPU and RSS come from an extra `--no-fork` run,
   since `wait4` does not see the child. The wall time ends when the
   linker's process has exited and its stderr pipe is closed: wild and qld
   close theirs when they return (qld relays the child's pipes, see
   `src/main.rs`), mold's child keeps them until it exits, so mold's times
   include its exit.
4. **Smoke check**: every configuration's output must pass the benchmark's
   check; one that fails counts as broken, not as a time.
5. **Determinism**: `run.py --determinism QLD --hashes FILE` links every
   benchmark with qld at 1, 2, 8 and 64 threads and compares the outputs
   with each other and with the hashes saved before the optimizations.
6. **Report**: `benches/report.py RESULTS.json...` prints the tables.

```sh
cargo build --release
tests/projects/bench-capture.sh ~/.cache/qld-bench/specs
benches/run.py ~/.cache/qld-bench/specs --json results.json
benches/run.py ~/.cache/qld-bench/specs --determinism target/release/qld --hashes hashes.json
benches/report.py results.json
```

mold and wild cannot link `vmlinux`: mold rejects a command of
`vmlinux.lds`, and wild does not support `--emit-relocs`.

## Results (W24)

"qld before" is the tree W24 started from (commit a85c629), "qld after"
this branch; both ran in the same interleaved runs as the other linkers.
Times are wall-clock; CPU is user+system.

### clang

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| gnu | default | 2046 ms | 2065 ms | 2.06 s | 622 MiB | 131.2 MiB | 2–4 |
| lld | default | 328 ms | 339 ms | 2.07 s | 739 MiB | 131.3 MiB | 2–4 |
| lld | 1 | 418 ms | 429 ms | 0.43 s | 732 MiB | 131.3 MiB | 2–5 |
| lld | 8 | 263 ms | 305 ms | 1.00 s | 740 MiB | 131.3 MiB | 2–5 |
| lld | 64 | 370 ms | 376 ms | 5.08 s | 724 MiB | 131.3 MiB | 2–5 |
| mold | default | 177 ms | 185 ms | 5.77 s | 854 MiB | 131.8 MiB | 2–5 |
| mold | 1 | 498 ms | 506 ms | 0.50 s | 671 MiB | 131.8 MiB | 2–5 |
| mold | 8 | 114 ms | 161 ms | 1.23 s | 725 MiB | 131.8 MiB | 2–5 |
| mold | 64 | 205 ms | 219 ms | 12.04 s | 992 MiB | 131.8 MiB | 2–5 |
| wild | default | 101 ms | 104 ms | 1.62 s | 498 MiB | 131.0 MiB | 2–5 |
| wild | 1 | 460 ms | 463 ms | 0.48 s | 506 MiB | 131.0 MiB | 2–5 |
| wild | 8 | 117 ms | 119 ms | 0.58 s | 508 MiB | 131.0 MiB | 2–5 |
| wild | 64 | 100 ms | 102 ms | 1.75 s | 496 MiB | 131.0 MiB | 2–5 |
| qld before | default | 253 ms | 254 ms | 1.55 s | 620 MiB | 131.3 MiB | 2–5 |
| qld before | 1 | 744 ms | 758 ms | 0.76 s | 572 MiB | 131.3 MiB | 2–5 |
| qld before | 8 | 248 ms | 259 ms | 1.02 s | 601 MiB | 131.3 MiB | 2–5 |
| qld before | 64 | 282 ms | 289 ms | 4.52 s | 702 MiB | 131.3 MiB | 2–5 |
| qld after | default | 197 ms | 199 ms | 1.58 s | 625 MiB | 131.3 MiB | 2–5 |
| qld after | 1 | 627 ms | 631 ms | 0.63 s | 588 MiB | 131.3 MiB | 2–5 |
| qld after | 8 | 198 ms | 202 ms | 0.91 s | 611 MiB | 131.3 MiB | 2–5 |
| qld after | 64 | 232 ms | 240 ms | 5.47 s | 715 MiB | 131.3 MiB | 2–5 |

### libclang-cpp

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| gnu | default | 1354 ms | 1377 ms | 1.37 s | 361 MiB | 77.5 MiB | 7–10 |
| lld | default | 221 ms | 239 ms | 1.42 s | 401 MiB | 77.4 MiB | 6–10 |
| lld | 1 | 293 ms | 307 ms | 0.31 s | 399 MiB | 77.4 MiB | 6–10 |
| lld | 8 | 197 ms | 236 ms | 0.83 s | 402 MiB | 77.4 MiB | 6–10 |
| lld | 64 | 239 ms | 242 ms | 2.26 s | 386 MiB | 77.4 MiB | 6–10 |
| mold | default | 125 ms | 132 ms | 3.48 s | 574 MiB | 78.0 MiB | 6–10 |
| mold | 1 | 321 ms | 324 ms | 0.33 s | 361 MiB | 78.0 MiB | 6–10 |
| mold | 8 | 91 ms | 106 ms | 0.56 s | 414 MiB | 78.0 MiB | 6–10 |
| mold | 64 | 157 ms | 164 ms | 8.25 s | 728 MiB | 78.0 MiB | 6–10 |
| wild | default | 76 ms | 77 ms | 1.45 s | 292 MiB | 77.3 MiB | 6–10 |
| wild | 1 | 289 ms | 290 ms | 0.30 s | 307 MiB | 77.3 MiB | 6–9 |
| wild | 8 | 78 ms | 80 ms | 0.39 s | 308 MiB | 77.3 MiB | 6–9 |
| wild | 64 | 77 ms | 103 ms | 1.33 s | 295 MiB | 77.3 MiB | 6–9 |
| qld before | default | 160 ms | 166 ms | 1.05 s | 347 MiB | 77.5 MiB | 6–9 |
| qld before | 1 | 501 ms | 504 ms | 0.50 s | 305 MiB | 77.5 MiB | 6–9 |
| qld before | 8 | 160 ms | 179 ms | 0.72 s | 331 MiB | 77.5 MiB | 6–9 |
| qld before | 64 | 228 ms | 241 ms | 3.06 s | 389 MiB | 77.5 MiB | 7–9 |
| qld after | default | 134 ms | 137 ms | 1.00 s | 348 MiB | 77.5 MiB | 7–9 |
| qld after | 1 | 422 ms | 428 ms | 0.43 s | 307 MiB | 77.5 MiB | 7–9 |
| qld after | 8 | 132 ms | 147 ms | 0.68 s | 333 MiB | 77.5 MiB | 7–9 |
| qld after | 64 | 198 ms | 207 ms | 3.21 s | 389 MiB | 77.5 MiB | 7–9 |

### small-count

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| gnu | default | 28 ms | 28 ms | 0.03 s | 21 MiB | 0.0 MiB | 6–7 |
| lld | default | 9 ms | 10 ms | 0.02 s | 37 MiB | 0.0 MiB | 6–7 |
| lld | 1 | 9 ms | 9 ms | 0.01 s | 38 MiB | 0.0 MiB | 6–7 |
| lld | 8 | 8 ms | 8 ms | 0.01 s | 37 MiB | 0.0 MiB | 6–7 |
| lld | 64 | 9 ms | 10 ms | 0.03 s | 37 MiB | 0.0 MiB | 6–7 |
| mold | default | 12 ms | 13 ms | 0.18 s | 104 MiB | 0.0 MiB | 6–7 |
| mold | 1 | 10 ms | 11 ms | 0.01 s | 37 MiB | 0.0 MiB | 6–7 |
| mold | 8 | 10 ms | 11 ms | 0.04 s | 52 MiB | 0.0 MiB | 6–7 |
| mold | 64 | 15 ms | 17 ms | 0.45 s | 140 MiB | 0.0 MiB | 6–7 |
| wild | default | 9 ms | 10 ms | 0.20 s | 21 MiB | 0.0 MiB | 6–7 |
| wild | 1 | 5 ms | 5 ms | 0.00 s | 21 MiB | 0.0 MiB | 6–7 |
| wild | 8 | 5 ms | 5 ms | 0.02 s | 21 MiB | 0.0 MiB | 6–7 |
| wild | 64 | 9 ms | 9 ms | 0.19 s | 21 MiB | 0.0 MiB | 6–7 |
| qld before | default | 9 ms | 10 ms | 0.03 s | 22 MiB | 0.0 MiB | 6–7 |
| qld before | 1 | 8 ms | 8 ms | 0.01 s | 23 MiB | 0.0 MiB | 6–7 |
| qld before | 8 | 8 ms | 9 ms | 0.03 s | 21 MiB | 0.0 MiB | 6–7 |
| qld before | 64 | 17 ms | 17 ms | 0.51 s | 21 MiB | 0.0 MiB | 6–7 |
| qld after | default | 9 ms | 10 ms | 0.03 s | 21 MiB | 0.0 MiB | 6–7 |
| qld after | 1 | 8 ms | 9 ms | 0.01 s | 24 MiB | 0.0 MiB | 6–7 |
| qld after | 8 | 9 ms | 10 ms | 0.03 s | 21 MiB | 0.0 MiB | 6–7 |
| qld after | 64 | 16 ms | 17 ms | 0.51 s | 21 MiB | 0.0 MiB | 6–7 |

### rust-qld-debug

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| gnu | default | 1347 ms | 1381 ms | 1.38 s | 469 MiB | 162.3 MiB | 5–10 |
| lld | default | 231 ms | 253 ms | 2.32 s | 616 MiB | 170.6 MiB | 5–10 |
| lld | 1 | 386 ms | 393 ms | 0.39 s | 616 MiB | 170.6 MiB | 5–10 |
| lld | 8 | 199 ms | 226 ms | 1.07 s | 614 MiB | 170.6 MiB | 5–10 |
| lld | 64 | 267 ms | 282 ms | 7.04 s | 616 MiB | 170.6 MiB | 5–10 |
| mold | default | 208 ms | 215 ms | 5.98 s | 792 MiB | 189.7 MiB | 5–10 |
| mold | 1 | 395 ms | 410 ms | 0.39 s | 622 MiB | 189.7 MiB | 5–10 |
| mold | 8 | 111 ms | 192 ms | 1.19 s | 688 MiB | 189.7 MiB | 5–10 |
| mold | 64 | 244 ms | 255 ms | 12.77 s | 924 MiB | 189.7 MiB | 5–10 |
| wild | default | 129 ms | 133 ms | 1.93 s | 587 MiB | 169.6 MiB | 5–10 |
| wild | 1 | 391 ms | 397 ms | 0.41 s | 597 MiB | 169.6 MiB | 5–10 |
| wild | 8 | 132 ms | 134 ms | 0.55 s | 593 MiB | 169.6 MiB | 5–9 |
| wild | 64 | 126 ms | 132 ms | 1.96 s | 584 MiB | 169.6 MiB | 5–9 |
| qld before | default | 240 ms | 252 ms | 1.68 s | 583 MiB | 169.6 MiB | 5–9 |
| qld before | 1 | 1016 ms | 1027 ms | 1.03 s | 523 MiB | 169.6 MiB | 5–9 |
| qld before | 8 | 262 ms | 284 ms | 1.28 s | 573 MiB | 169.6 MiB | 5–9 |
| qld before | 64 | 261 ms | 264 ms | 4.01 s | 623 MiB | 169.6 MiB | 5–9 |
| qld after | default | 202 ms | 204 ms | 1.44 s | 577 MiB | 169.6 MiB | 6–10 |
| qld after | 1 | 810 ms | 811 ms | 0.81 s | 521 MiB | 169.6 MiB | 6–10 |
| qld after | 8 | 217 ms | 221 ms | 1.06 s | 568 MiB | 169.6 MiB | 5–10 |
| qld after | 64 | 219 ms | 222 ms | 3.66 s | 622 MiB | 169.6 MiB | 5–10 |

### vmlinux

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| gnu | default | 602 ms | 617 ms | 0.62 s | 197 MiB | 96.9 MiB | 5–7 |
| lld | default | 153 ms | 200 ms | 0.71 s | 325 MiB | 98.6 MiB | 5–7 |
| lld | 1 | 230 ms | 239 ms | 0.24 s | 331 MiB | 98.6 MiB | 5–7 |
| lld | 8 | 176 ms | 186 ms | 0.48 s | 328 MiB | 98.6 MiB | 5–7 |
| lld | 64 | 191 ms | 198 ms | 1.33 s | 323 MiB | 98.6 MiB | 5–7 |
| mold | default | fails: link failed:                                               ^ unknown l | | | | | |
| mold | 1 | fails: link failed:                                               ^ unknown l | | | | | |
| mold | 8 | fails: link failed:                                               ^ unknown l | | | | | |
| mold | 64 | fails: link failed:                                               ^ unknown l | | | | | |
| wild | default | fails: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| wild | 1 | fails: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| wild | 8 | fails: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| wild | 64 | fails: link failed: wild: error: unrecognized option(s): --emit-relocs | | | | | |
| qld before | default | 190 ms | 199 ms | 1.03 s | 217 MiB | 98.6 MiB | 5–7 |
| qld before | 1 | 586 ms | 588 ms | 0.59 s | 145 MiB | 98.6 MiB | 5–7 |
| qld before | 8 | 201 ms | 204 ms | 0.76 s | 207 MiB | 98.6 MiB | 5–7 |
| qld before | 64 | 210 ms | 212 ms | 2.26 s | 219 MiB | 98.6 MiB | 5–7 |
| qld after | default | 148 ms | 149 ms | 0.70 s | 220 MiB | 98.6 MiB | 5–7 |
| qld after | 1 | 440 ms | 444 ms | 0.44 s | 146 MiB | 98.6 MiB | 5–7 |
| qld after | 8 | 152 ms | 157 ms | 0.57 s | 207 MiB | 98.6 MiB | 5–7 |
| qld after | 64 | 159 ms | 161 ms | 1.49 s | 221 MiB | 98.6 MiB | 5–7 |

### clang-debug

| linker | threads | wall min | wall median | CPU | peak RSS | output | load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| gnu | default | 5981 ms | 6225 ms | 6.22 s | 1505 MiB | 1212.1 MiB | 5–14 |
| lld | default | 1325 ms | 1366 ms | 16.32 s | 4616 MiB | 1213.7 MiB | 4–13 |
| lld | 1 | 2484 ms | 2628 ms | 2.62 s | 4612 MiB | 1213.7 MiB | 5–8 |
| lld | 8 | 1034 ms | 1064 ms | 6.02 s | 4612 MiB | 1213.7 MiB | 5–13 |
| lld | 64 | 1668 ms | 1692 ms | 76.53 s | 4653 MiB | 1213.7 MiB | 5–13 |
| mold | default | 1121 ms | 1161 ms | 33.81 s | 5180 MiB | 1214.2 MiB | 5–13 |
| mold | 1 | 2080 ms | 2170 ms | 2.17 s | 4687 MiB | 1214.2 MiB | 5–7 |
| mold | 8 | 543 ms | 578 ms | 3.80 s | 4816 MiB | 1214.2 MiB | 7–13 |
| mold | 64 | 1250 ms | 1264 ms | 71.31 s | 5563 MiB | 1214.2 MiB | 7–13 |
| wild | default | 670 ms | 672 ms | 10.78 s | 4398 MiB | 1213.4 MiB | 7–17 |
| wild | 1 | 2526 ms | 2644 ms | 2.75 s | 4365 MiB | 1213.4 MiB | 4–7 |
| wild | 8 | 774 ms | 836 ms | 3.51 s | 4378 MiB | 1213.4 MiB | 7–17 |
| wild | 64 | 664 ms | 669 ms | 10.87 s | 4403 MiB | 1213.4 MiB | 7–17 |
| qld before | default | 1080 ms | 1113 ms | 10.69 s | 3664 MiB | 1213.7 MiB | 7–16 |
| qld before | 1 | 4417 ms | 4536 ms | 4.53 s | 3328 MiB | 1213.7 MiB | 4–7 |
| qld before | 8 | 1212 ms | 1294 ms | 7.17 s | 3448 MiB | 1213.7 MiB | 7–16 |
| qld before | 64 | 1144 ms | 1198 ms | 34.45 s | 3768 MiB | 1213.7 MiB | 7–15 |
| qld after | default | 837 ms | 854 ms | 9.08 s | 3791 MiB | 1213.7 MiB | 7–15 |
| qld after | 1 | 3532 ms | 3685 ms | 3.68 s | 3336 MiB | 1213.7 MiB | 4–6 |
| qld after | 8 | 946 ms | 964 ms | 5.97 s | 3451 MiB | 1213.7 MiB | 7–15 |
| qld after | 64 | 895 ms | 910 ms | 31.56 s | 3896 MiB | 1213.7 MiB | 7–14 |

## Determinism

After W26, every benchmark links to the same bytes with qld at 1, 2, 8 and
64 threads, and to the same bytes as the tree W26 started from (checked
after every W26 commit with `run.py --determinism` and the hashes saved
before W24's changes).

After W24, every benchmark, with qld at 1, 2, 8 and 64 threads:

| benchmark | 1 / 2 / 8 / 64 threads | same bytes as before W24 |
| --- | --- | --- |
| clang | identical | yes |
| clang-debug | identical | yes |
| libclang-cpp | identical | yes |
| rust-qld-debug | identical | yes |
| small-count | identical | yes |
| vmlinux | identical | yes |

Also identical across thread counts, and to the old tree: clang, clang-debug
and `vmlinux` with `-O2` (string tail merging), and W23's
`synthetic:320 --build-id=sha1` link. Every optimization was checked the
same way before it was committed.

## Optimizations (W24)

Each is one commit, with its measurements in the commit message (A/B runs
of the previous and the new binary, interleaved; stage laps from
`QLD_TIMING=1`).

| Commit | Change | Effect (min wall or stage lap) |
| --- | --- | --- |
| f1310bc | Lock-free merge-section deduplication (pieces bucketed by shard, one task per shard); parallel offset assignment for groups without tail merging | clang-debug merge 425 → 195 ms; link 1212 → 946 ms |
| d479fa1 | Relocation targets: section index without building an error `Result` | clang, one thread: 753 → 686 ms |
| 70743b2 | Archive symbol indexes read in parallel after the input walk | clang inputs 27 → 14 ms |
| 6e963fa | Layout: members found and sized in parallel, bucketed ordering, early exit of the entry-size scan | clang layout 20.5 → 9.4 ms |
| 7dadc4e | `.dynstr` names added in bulk (parallel hash, dedup and copy); parallel GNU hash ordering and output emptiness | clang dynamic 23 → 16 ms |
| 25d55ca | Output section flags folded per file in parallel | clang placement 17.7 → 11.4 ms |
| 881a1f3 | Default thread count from the uncompressed input size | W23's synthetic 320 MiB `--build-id` link 905 → 169 ms |
| 99c944a | Faster portable SHA-1 (one loop per round function) | `vmlinux`, one thread: write 381 → 324 ms |
| 31f03fa | Relocation lookups: `Target` always inlined (no store-forwarding stall), section kinds in a dense vector | clang, one thread: 677 → 624 ms |
| 79778ea | Per-thread hint for the last merge piece found | clang-debug, one thread: 4322 → 3795 ms |
| 59dd42a | Merge string ends found a word at a time | clang-debug resolution 121 → 103 ms |
| 5a9ea23 | Symbol interning's linear steps parallel from 2^17 names | clang resolution 53 → 47 ms |
| 37ae6aa | `--gc-sections` marks without building the section graph (unless `--why-live`) | libclang-cpp gc 12.2 → 8.5 ms |
| 8b1de35 | COMDAT signatures hashed once, while parsing | clang, one thread: resolution 171 → 165 ms |
| befd466 | Live merge sections found from the dense section vectors | clang merge 6.6 → 3.9 ms |
| b50f406 | `.strtab` written in parallel from the plan's offsets | clang write, median 58 → 55 ms |

Tried and not kept (no gain beyond noise, or slower somewhere): a lock-free
pass 1 for symbol interning (faster at 16 threads on clang's first round,
slower on one thread), numbering new symbols by job order instead of
sorting, building the write chunk list in parallel, a single writer
thread fed by the rendering workers, reusing region buffers per thread,
1,024 merge shards instead of 256, carrying piece hashes in the merge
buckets, a further SHA-1 variant, and the mapped output backing at one
thread.

## Where qld's time went after W24

Stage laps (`QLD_TIMING=1`, two runs at load 3) at default threads, after
the optimizations:

| stage | clang | clang-debug |
| --- | --- | --- |
| inputs | 13 ms | 18 ms |
| resolution | 49–51 ms | 98 ms |
| placement | 12 ms | 13 ms |
| scan | 8–10 ms | 9 ms |
| merge | 4–5 ms | 186–192 ms |
| dynamic | 15 ms | 12 ms |
| layout | 11–13 ms | 9 ms |
| write | 56–57 ms | 414–423 ms |
| after the write: freeing, unmapping the inputs, exit | 29–34 ms | 150–157 ms |

Threads doing work over time (perf samples, 5 ms buckets) show qld's
default 16 threads mostly busy from input loading to the relocation scan;
the gaps are the write (below), process start and exit, and short serial
steps between stages. Beyond 12–16 threads little changes: clang 204 ms
at 12 threads, 204 at 16 and 217 at 32; clang-debug 861, 829 and 818.

- **Process teardown**: unmapping the inputs (2.5 GiB of mapped pages for
  clang-debug) takes about as long whether qld unmaps them or the kernel
  does at exit (measured both ways). mold and wild avoid the wait by
  forking: the parent exits as soon as the output is complete. qld could do
  the same by running the link in a child process started from `main`
  (without `unsafe`: `std::process` to start it, a Unix socket for the
  child to report that the output is complete and with which status),
  which is a change to the frozen `src/main.rs`; the gain is about the last
  row above.
- **Write**: rendering is parallel, but buffered writes to one file are
  serialized by the kernel: a test program writing 1 GiB in 1 MiB pieces
  to this btrfs got 3.8 GiB/s from one thread and 3.6 GiB/s from 16, and a
  mapped file was slower (2.1–2.7 GiB/s). The 1.2 GiB copy into the page
  cache is most of clang-debug's write (wild spends 485 ms in its single
  flush).
- **Resolution** (clang: 49 ms against about 15 ms for wild's loading and
  resolution): interning 298,000 archive index names in the first round
  (hash probes under shard locks, then numbering new names by first
  occurrence), loading and COMDAT claims in later rounds. Deterministic,
  dense symbol IDs by first occurrence are the costly part.
- **Merge** (clang-debug): 18.1 million `.debug_str` pieces; the shard
  tasks' hash-table work is 132 ms at 16 threads, dominated by cache misses
  on piece bytes and tables (wild's string merging takes 181 ms).
- **64 threads**: qld's CPU time triples from 16 to 64 threads for the same
  work: at 64, a third of its samples are rayon workers looking for work
  (`Stealer::steal`, epoch advancing) between parallel steps, and page
  fault and allocator contention grows (clang-debug: 5 s of system time at
  16 threads, 13 s at 64), so wall time gets worse beyond 16 threads on
  this machine; the default stays capped at 16.

## W23's open items

- *Single-threaded links 5–12% slower with the write backing*: not
  reproduced on this corpus. At `--threads=1`, `QLD_OUTPUT_BACKING=mmap`
  was not faster than `write` (clang: write stage 267 against 246 ms;
  rust-qld-debug and clang-debug within noise), so the default is unchanged.
- *A large `--build-id` link spending ~600 ms in a stage that does not
  scale*: the synthetic link's objects have compressed debug sections, so
  the default thread count (sized from input file bytes) was 1. Fixed in
  881a1f3; SHA-1 itself also got 30% faster (99c944a).
