#!/usr/bin/env python3
"""Measure x86-64 partial links of section, COMDAT and mergeable data workloads."""

import argparse
import hashlib
import json
from pathlib import Path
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


def assembly(count, pattern):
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


def measure(linker, directory, count, repeat, pattern):
    subprocess.run(["as", "--64", "-o", "many.o"], cwd=directory, check=True,
                   input=assembly(count, pattern), text=True)
    normal = [linker, "-r", "-o", "out.o", "many.o"]
    traced = [linker, "-r", "-o", "traced.o", "many.o", "--no-fork", "--threads=1",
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
        if expected is None:
            expected = digest(directory / "out.o")
        if any(digest(directory / name) != expected for name in ("out.o", "traced.o")):
            raise RuntimeError(f"output changed for {pattern} at size {count}")
        trace = json.loads((directory / "times.json").read_text())
        placement = next(event["dur"] for event in trace["traceEvents"]
                         if event["name"] == "script placement")
        times.append(((mid - start) / 1e6, (end - mid) / 1e6, placement / 1e3))
    return [median(samples) for samples in zip(*times)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qld", type=Path)
    parser.add_argument("--pattern", default="code",
                        choices=["code", "mixed", "notes", "groups", "large-group", "merge"],
                        help="code, mixed data, notes, many groups, one large group, "
                             "or pairs of four-byte mergeable strings and constants")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--sizes", type=int, nargs="+",
                        help="input section counts, or pairs of records for merge")
    args = parser.parse_args()
    if args.sizes is None:
        args.sizes = ([65536, 1048576, 4194304] if args.pattern == "merge"
                      else [4000, 8000, 16000, 32000])
    if min(args.repeat, *args.sizes) < 1:
        parser.error("sizes and repeat must be positive")
    unit = "pairs" if args.pattern == "merge" else "sections"
    print(f"{unit:>8}    default ms    traced 1t ms    placement ms")
    with tempfile.TemporaryDirectory() as directory:
        for count in args.sizes:
            normal, traced, placement = measure(
                args.qld.resolve(), Path(directory), count, args.repeat, args.pattern
            )
            print(f"{count:8}  {normal:12.2f}  {traced:14.2f}  {placement:14.2f}")


if __name__ == "__main__":
    main()
