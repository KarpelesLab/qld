#!/usr/bin/env python3
"""Recreate focused qld scaling tests on x86-64 Linux, comparing one or more builds."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess
import tempfile

from run import run_one


def prepare(work, case, count):
    """Generate all inputs outside the timed loop."""
    def run(*args, data=""):
        subprocess.run(args, cwd=work, input=data, text=True, check=True)

    common = ["--no-fork", "--threads=1"]
    if case == "why-live":
        source = ['.section .text.start,"ax"', ".globl _start", "_start:"]
        source.extend(f"call func{i}" for i in range(0, count, 2))
        source.append("ret")
        for i in range(count):
            source.extend([f'.section .text.f{i},"ax"', f".globl func{i}", f"func{i}: ret"])
        run("as", "--64", "-o", "main.o", data="\n".join(source) + "\n")
        yield case, [*common, "--gc-sections", "--why-live=func*", "main.o"]
    elif case == "imports":
        exports = "".join(f"f{i:04}\n" for i in range(count))
        (work / "exports.def").write_text(f"LIBRARY example.dll\nEXPORTS\n{exports}")
        run("llvm-dlltool", "-d", "exports.def", "-l", "example.a", "-m", "i386:x86-64")
        run("x86_64-w64-mingw32-as", "-o", "main.o",
            data=".text\n.globl main\nmain: call f0001\nret\n")
        yield case, [*common, "-m", "i386pep", "-e", "main",
                     "--no-insert-timestamp", "main.o", "example.a"]
    elif case == "frames":
        source = ['.section .text$start,"x"', ".globl _start", "_start: ret"]
        for i in range(1, count):
            source.extend([f'.section .text$f{i},"x"', f"_f{i}: ret"])
        source.extend(['.section .eh_frame,"dr"', ".long 12,0,0,0", ".long 12,20,_start,1"])
        source.extend(f".long 12,{20 + i * 16},_f{i},1" for i in range(1, count))
        run("i686-w64-mingw32-as", "-o", "main.o", data="\n".join(source) + "\n")
        yield case, [*common, "-m", "i386pe", "-e", "_start",
                     "--no-insert-timestamp", "--gc-sections", "main.o"]
    elif case == "universal":
        source = (".text\n.globl _live\n_live: ret\n.section __DWARF,__debug_str,regular,debug\n"
                  f".space {count * 1024 * 1024}\n.byte 0\n")
        for arch in ["arm64", "x86_64"]:
            run("clang", "-target", f"{arch}-apple-macos13", "-x", "assembler", "-c", "-",
                "-o", f"{arch}.o", data=source)
            run("llvm-ar", "--format=darwin", "rcs", f"{arch}.a", f"{arch}.o")
        for ext in ["o", "a"]:
            path = f"universal.{ext}"
            run("llvm-lipo", "-create", "x86_64." + ext, "arm64." + ext, "-output", path)
            # The /dev path keeps qld in-process so wait4 sees the linker's peak RSS.
            flags = ["-map", "/dev/null", "-arch", "x86_64", "-arch", "arm64",
                     "-dylib", "-u", "_live"]
            yield f"{path} explicit", [*flags, "-platform_version", "macos", "13", "13", path]
            yield f"{path} inferred", [*flags, path]


def measure(work, case, count, builds, runs):
    executables = []
    for index, build in enumerate(builds):
        if case == "universal":
            path = work / str(index) / "ld64.qld"
            path.parent.mkdir()
            path.symlink_to(build)
            executables.append(path)
        else:
            executables.append(build)

    for name, flags in prepare(work, case, count):
        timings = [[] for _ in builds]
        peaks = [[] for _ in builds]
        expected = None
        output = work / "out"
        for _ in range(runs):
            for i, linker in enumerate(executables):
                output.unlink(missing_ok=True)
                sample = run_one([linker, *flags, "-o", "out"], work, None)
                if not sample["ok"]:
                    raise RuntimeError(f"{name} failed with {builds[i]}\n{sample['stderr']}")
                diagnostics = sample["stderr"]
                if case == "why-live" and (
                    diagnostics.count("live symbol:") != (count + 1) // 2
                    or diagnostics.count("is removed") != count // 2
                ):
                    raise RuntimeError(f"{builds[i]} gave incorrect --why-live counts")
                result = (sha256(output.read_bytes()).hexdigest(), sha256(diagnostics.encode()).hexdigest())
                if expected is not None and result != expected:
                    raise RuntimeError(f"{name} output or diagnostics changed with {builds[i]}")
                expected = result
                timings[i].append(sample["wall"] * 1000)
                peaks[i].append(sample["rss_kib"] / 1024)
        for build, times, rss in zip(builds, timings, peaks):
            yield dict(case=name, size=count, linker=str(build), wall_ms=median(times),
                       peak_mib=median(rss), sha256=expected[0], stderr_sha256=expected[1],
                       wall_samples_ms=times, rss_samples_mib=rss)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=["why-live", "imports", "frames", "universal"])
    parser.add_argument("qld", nargs="+", type=Path, help="qld builds to run in alternation")
    parser.add_argument("--sizes", nargs="+", type=int,
                        help="number of functions, exports, frames or MiB of DWARF per slice")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    defaults = {"why-live": [2000, 8000, 16000], "universal": [64]}
    sizes = args.sizes or defaults.get(args.case, [4000, 8000, 16000, 32000])
    if args.runs < 1 or min(sizes) < (2 if args.case == "imports" else 1):
        parser.error("runs and sizes must be positive, with at least two exports for imports")
    builds = [path.resolve(strict=True) for path in args.qld]
    rows = []
    print("| Case | Size | Build | Median ms | Median peak MiB | SHA-256 prefix |")
    print("| --- | ---: | --- | ---: | ---: | --- |")
    for count in sizes:
        with tempfile.TemporaryDirectory() as tmp:
            for row in measure(Path(tmp), args.case, count, builds, args.runs):
                rows.append(row)
                print(f"| {row['case']} | {count} | {Path(row['linker']).name} | "
                      f"{row['wall_ms']:.2f} | {row['peak_mib']:.2f} | "
                      f"{row['sha256'][:16]} |", flush=True)
    if args.json:
        args.json.write_text(json.dumps(rows, indent=2) + "\n")


if __name__ == "__main__":
    main()
