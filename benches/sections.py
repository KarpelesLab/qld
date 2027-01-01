#!/usr/bin/env python3
"""Measure relocatable links of an x86-64 object with many input sections."""

import argparse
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


def measure(linker, directory, count, repeat, pattern):
    source = "".join(section(i, pattern) for i in range(count))
    if pattern == "groups":
        # A final ungrouped input needs a lookup among all the equal names.
        source += '.section .repeated,"ax",@progbits\nret\n'
    subprocess.run(["as", "--64", "-o", "many.o"], cwd=directory, check=True,
                   input=source, text=True)
    normal = [linker, "-r", "-o", "out.o", "many.o"]
    traced = normal + ["--no-fork", "--threads=1", "--time-trace=times.json",
                       "--time-trace-granularity=0"]
    times = []
    for _ in range(repeat):
        start = perf_counter_ns()
        subprocess.run(normal, cwd=directory, check=True)
        mid = perf_counter_ns()
        subprocess.run(traced, cwd=directory, check=True)
        end = perf_counter_ns()
        trace = json.loads((directory / "times.json").read_text())
        placement = next(event["dur"] for event in trace["traceEvents"]
                         if event["name"] == "script placement")
        times.append(((mid - start) / 1e6, (end - mid) / 1e6, placement / 1e3))
    return [median(samples) for samples in zip(*times)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qld", type=Path)
    parser.add_argument("--pattern", choices=["code", "mixed", "notes", "groups"], default="code",
                        help="functions, alternating functions and data, two notes then functions, or same-named COMDAT groups")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--sizes", type=int, nargs="+", default=[4000, 8000, 16000, 32000])
    args = parser.parse_args()
    if min(args.repeat, *args.sizes) < 1:
        parser.error("sizes and repeat must be positive")
    print("sections    default ms    traced 1t ms    placement ms")
    with tempfile.TemporaryDirectory() as directory:
        for count in args.sizes:
            normal, traced, placement = measure(
                args.qld.resolve(), Path(directory), count, args.repeat, args.pattern
            )
            print(f"{count:8}  {normal:12.2f}  {traced:14.2f}  {placement:14.2f}")


if __name__ == "__main__":
    main()
