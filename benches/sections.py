#!/usr/bin/env python3
"""Measure relocatable links of an x86-64 object with many function sections."""

import argparse
import json
from pathlib import Path
from statistics import median
import subprocess
import tempfile
from time import perf_counter_ns


def measure(linker, directory, count, repeat):
    source = "".join(
        f'.section .text.f{i},"ax",@progbits\n.global f{i}\nf{i}: ret\n'
        for i in range(count)
    )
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
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--sizes", type=int, nargs="+", default=[4000, 8000, 16000, 32000])
    args = parser.parse_args()
    if min(args.repeat, *args.sizes) < 1:
        parser.error("sizes and repeat must be positive")
    print("sections    default ms    traced 1t ms    placement ms")
    with tempfile.TemporaryDirectory() as directory:
        for count in args.sizes:
            normal, traced, placement = measure(
                args.qld.resolve(), Path(directory), count, args.repeat
            )
            print(f"{count:8}  {normal:12.2f}  {traced:14.2f}  {placement:14.2f}")


if __name__ == "__main__":
    main()
