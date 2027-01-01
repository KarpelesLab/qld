#!/usr/bin/env python3
"""Measure synthetic x86-64 section, relocation, folding and export workloads."""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import re
from statistics import median
import subprocess
import tempfile
from time import perf_counter_ns


def section(index, pattern):
    if pattern == "groups":
        return f'.section .repeated,"axG",@progbits,f{index},comdat\n.global f{index}\nf{index}: ret\n'
    if pattern == "mixed" and index % 2:
        return f'.section .data.f{index},"aw",@progbits\n.global f{index}\nf{index}: .long 0\n'
    if pattern == "notes" and index < 2:
        return f'.section .note.f{index},"a",@note\n.long 0,0,1\n'
    return f'.section .text.f{index},"ax",@progbits\n.global f{index}\nf{index}: ret\n'


POINTERS = ("pointers", "relr")
EXPORTS = ("exports-gnu", "exports-sysv", "exports-both")


def chains(count):
    # Two identical chains and one with a distinct leaf. Only relocation
    # targets distinguish their callers, all the way back to the roots.
    lines = [".text", ".globl _start", "_start: ret"]
    for family, leaf in (("a", "ret"), ("b", "ret"), ("c", "nop; ret")):
        for i in range(count):
            name = f"{family}{i}"
            code = leaf if i + 1 == count else f"call {family}{i + 1}; ret"
            lines.extend([f'.section .text.{name},"ax",@progbits', f".globl {name}",
                          f"{name}: {code}"])
    lines.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(lines) + "\n"


def live_groups(count):
    return count - count // 4


def gc_groups(count):
    # Tree traversal reaches three quarters of the groups. Their data
    # has no references, so only the group edge can keep it alive.
    lines = []
    for i in range(count):
        lines.extend([f'.section .text.fn{i},"axG",@progbits,fn{i},comdat',
                      f'.globl fn{i}', f'fn{i}:'])
        for child in (2 * i + 1, 2 * i + 2):
            if child < live_groups(count):
                lines.append(f'call fn{child}')
        lines.extend(['ret', f'.section .rodata.fn{i},"aG",@progbits,fn{i},comdat',
                      f'.globl data{i}', f'data{i}: .quad {i}'])
    lines.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(lines) + "\n"


def export_name(i):
    return f"symbolPrefix_{i:06}_export"


def assembly(count, pattern):
    if pattern == "gc":
        return gc_groups(count)
    if pattern == "chains":
        return chains(count)
    if pattern in EXPORTS or pattern in ("versions", "dynamic-list"):
        names = (export_name(i) for i in range(count))
        return (".text\n" + "".join(f".globl {name}\n{name}: nop\n" for name in names)
                + '.section .note.GNU-stack,"",@progbits\n')
    if pattern in POINTERS:
        # Keep one imported address after the local pointers so the
        # packed workload still has a symbolic .rela.dyn entry to emit.
        return f""".text
.globl api
.hidden api
api: ret
.data
.p2align 3
.rept {count}
.quad api + 4
.endr
.quad external
.section .note.GNU-stack,"",@progbits
"""
    if pattern == "merge":
        # Assemble large inputs without constructing millions of source lines.
        return f""".section .rodata.str1.1,"aMS",@progbits,1
.fill {count},4,0x00636261
.section .rodata.cst4,"aM",@progbits,4
.fill {count},4,0x44332211
.section .note.GNU-stack,"",@progbits
"""
    if pattern == "large-group":
        return ('.globl g\n.section .data.g,"awG",@progbits,g,comdat\ng: .long 1\n'
                + "".join(f'.section .data.g{i},"awG",@progbits,g,comdat\n.long {i}\n'
                          for i in range(1, count)))
    source = "".join(section(i, pattern) for i in range(count))
    if pattern == "groups":
        # A final ungrouped input needs a lookup among all the equal names.
        source += '.section .repeated,"ax",@progbits\nret\n'
    return source


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.digest()


def check_pointers(directory, count, packed):
    output = subprocess.check_output(["readelf", "-Wd", "out.o"], cwd=directory)
    tags = dict(re.findall(rb"\((REL[A-Z]+)\)\s+(0x[0-9a-fA-F]+|[0-9]+)", output))
    # One RELA for the imported address. The local pointers use either
    # individual RELAs or one RELR address followed by 63-bit bitmaps.
    expected = {b"RELAENT": 24, b"RELASZ": 24 if packed else 24 * (count + 1)}
    if packed:
        expected.update({b"RELRENT": 8, b"RELRSZ": 8 * (1 + (count - 1 + 62) // 63)})
    else:
        expected[b"RELACOUNT"] = count
    if b"RELA" not in tags or (b"RELR" in tags) != packed:
        raise RuntimeError(f"unexpected dynamic relocation tags: {tags}")
    for name, value in expected.items():
        if int(tags.get(name, b"-1"), 0) != value:
            raise RuntimeError(f"expected {name.decode()} = {value}, got {tags.get(name)}")


def check_gc(directory, count):
    symbols = subprocess.check_output(["nm", "--defined-only", "out.o"], cwd=directory, text=True)
    actual = set(re.findall(r" (fn[0-9]+|data[0-9]+)$", symbols, re.MULTILINE))
    expected = {f"{prefix}{i}" for i in range(live_groups(count)) for prefix in ("fn", "data")}
    if actual != expected:
        raise RuntimeError(f"wrong GC result for {len(actual ^ expected)} symbols")


def check_versions(directory, count):
    table = subprocess.check_output(["readelf", "-W", "--dyn-syms", "out.o"],
                                    cwd=directory, text=True)
    names = set(re.findall(r" (symbolPrefix_[0-9]+_export@@API)$", table, re.MULTILINE))
    if names != {export_name(i) + "@@API" for i in range(count)}:
        raise RuntimeError("incorrect versioned export set")


def check_dynamic_list(directory, count):
    table = subprocess.check_output(["readelf", "-W", "--dyn-syms", "out.o"],
                                    cwd=directory, text=True)
    names = re.findall(r" (symbolPrefix_[0-9]+_export)$", table, re.MULTILINE)
    if sorted(names) != sorted(export_name(i) for i in range(0, count, 2)):
        raise RuntimeError("incorrect dynamic list exports")


def check_chains(directory, count):
    symbols = subprocess.check_output(["nm", "--defined-only", "out.o"], cwd=directory, text=True)
    addresses = {}
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) == 3 and re.fullmatch("[abc][0-9]+", fields[2]):
            addresses[fields[2]] = int(fields[0], 16)
    for i in range(count):
        if addresses[f"a{i}"] != addresses[f"b{i}"]:
            raise RuntimeError(f"identical chain nodes at depth {i} did not fold")
    if len(addresses) != 3 * count or len(set(addresses.values())) != 2 * count:
        raise RuntimeError("unexpected number of chain nodes or folded addresses")


def check_exports(directory, count):
    # Each symbol marks one nop. Exercise the host loader's hash lookup,
    # including both ends and samples throughout the input. Give the DSO
    # a private path to avoid loader reuse on the next measurement.
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        image = Path(tmp).resolve() / "exports.so"
        (directory / "out.o").rename(image)
        library = ctypes.CDLL(str(image))

        def address(i):
            return ctypes.cast(library[export_name(i)], ctypes.c_void_p).value

        base = address(0)
        for i in sorted({(count - 1) * n // 32 for n in range(33)}):
            if address(i) != base + i:
                raise RuntimeError(f"incorrect lookup for {export_name(i)}")


def measure(linker, directory, count, repeat, pattern):
    subprocess.run(["as", "--64", "-o", "many.o"], cwd=directory, check=True,
                   input=assembly(count, pattern), text=True)
    flags, stage = ["-r"], "script placement"
    if pattern in POINTERS:
        flags, stage = ["-shared"], "layout"
        if pattern == "relr":
            flags.extend(["-z", "pack-relative-relocs"])
    elif pattern == "gc":
        flags, stage = ["-static", "--gc-sections", "-e", "fn0"], "gc"
    elif pattern == "versions":
        names = "".join(f" {export_name(i)};\n" for i in range(count))
        (directory / "exports.map").write_text("API { global:\n" + names + "local: *; };\n")
        flags = ["-shared", "--version-script=exports.map", "--no-undefined-version",
                 "-soname", "exports.so"]
        stage = "placement"
    elif pattern == "dynamic-list":
        names = "".join(f" {export_name(i)};\n" for i in range(0, count, 2))
        (directory / "exports.list").write_text("{\n" + names + "};\n")
        flags = ["-pie", "-e", export_name(0), "--dynamic-list=exports.list"]
        stage = "placement"
    elif pattern == "chains":
        flags, stage = ["--icf=all"], "icf"
    elif pattern in EXPORTS:
        flags, stage = ["-shared", "--hash-style=" + pattern.removeprefix("exports-")], "dynamic"
    normal = [linker, *flags, "-o", "out.o", "many.o"]
    traced = [linker, *flags, "-o", "traced.o", "many.o", "--no-fork", "--threads=1",
              "--time-trace=times.json", "--time-trace-granularity=0"]
    expected = None
    times = []
    for _ in range(repeat):
        start = perf_counter_ns()
        subprocess.run(normal, cwd=directory, check=True)
        mid = perf_counter_ns()
        subprocess.run(traced, cwd=directory, check=True)
        end = perf_counter_ns()
        # Keep output comparison outside the timed interval.
        actual = digest(directory / "out.o")
        if expected is None:
            expected = actual
            if pattern in POINTERS:
                check_pointers(directory, count, pattern == "relr")
            elif pattern == "gc":
                check_gc(directory, count)
            elif pattern == "versions":
                check_versions(directory, count)
            elif pattern == "dynamic-list":
                check_dynamic_list(directory, count)
            elif pattern == "chains":
                check_chains(directory, count)
            elif pattern in EXPORTS:
                check_exports(directory, count)
        if actual != expected or digest(directory / "traced.o") != expected:
            raise RuntimeError(f"output changed for {pattern} at size {count}")
        trace = json.loads((directory / "times.json").read_text())
        duration = next(event["dur"] for event in trace["traceEvents"] if event["name"] == stage)
        times.append(((mid - start) / 1e6, (end - mid) / 1e6, duration / 1e3))
    return [median(samples) for samples in zip(*times)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qld", type=Path)
    parser.add_argument("--pattern", default="code",
                        choices=["code", "mixed", "notes", "groups", "large-group", "merge",
                                 "gc", "versions", "dynamic-list", "chains", *POINTERS, *EXPORTS],
                        help="code, mixed data, notes, many groups, one large group, "
                             "mergeable records, GC groups, versions, dynamic lists, call chains, "
                             "pointers or exports")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--sizes", type=int, nargs="+",
                        help="section, record pair, pointer or export counts, or chain depths")
    args = parser.parse_args()
    if args.sizes is None:
        if args.pattern in POINTERS:
            args.sizes = [65536, 262144, 1048576]
        elif args.pattern == "chains":
            args.sizes = [32, 256, 1024, 4096]
        elif args.pattern in EXPORTS or args.pattern in ("versions", "dynamic-list"):
            args.sizes = [10000, 50000, 150000]
        elif args.pattern == "merge":
            args.sizes = [65536, 1048576, 4194304]
        else:
            args.sizes = [4000, 8000, 16000, 32000]
    if min(args.repeat, *args.sizes) < 1:
        parser.error("sizes and repeat must be positive")
    unit = "pairs" if args.pattern == "merge" else "sections"
    stage = "placement"
    if args.pattern in POINTERS:
        unit, stage = "pointers", "layout"
    elif args.pattern == "gc":
        unit, stage = "groups", "gc"
    elif args.pattern == "versions":
        unit = "versions"
    elif args.pattern == "dynamic-list":
        unit = "symbols"
    elif args.pattern == "chains":
        unit, stage = "depth", "icf"
    elif args.pattern in EXPORTS:
        unit, stage = "exports", "dynamic"
    print(f"{unit:>8}    default ms    traced 1t ms    {stage:>9} ms")
    with tempfile.TemporaryDirectory() as directory:
        for count in args.sizes:
            normal, traced, duration = measure(
                args.qld.resolve(), Path(directory), count, args.repeat, args.pattern
            )
            print(f"{count:8}  {normal:12.2f}  {traced:14.2f}  {duration:14.2f}")


if __name__ == "__main__":
    main()
