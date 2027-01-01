#!/usr/bin/env python3
"""Publish a small reproducible Linux benchmark alongside the CI release build.

Run at the crate root. Only measurements, environment details and hashes
belong in the result directory. Captures and linked images are temporary.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from sections import EXPORTS, POINTERS, measure


def run(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, text=True)
    if result.returncode:
        print(result.stdout, file=sys.stderr)
        result.check_returncode()
    return result.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qld", type=Path, help="release binary to measure")
    parser.add_argument("results", type=Path, help="directory for Markdown and JSON")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    qld = args.qld.resolve(strict=True)
    results = args.results.resolve()
    results.mkdir(parents=True, exist_ok=True)
    metadata = {
        "commit": run("git", "rev-parse", "HEAD"),
        "rustc": run("rustc", "--version"),
        "gnu_ld": run("ld.bfd", "--version").splitlines()[0],
        "cpus": len(os.sched_getaffinity(0)),
        "runs": args.runs,
    }
    summary = [
        "## Linux linker benchmarks",
        f"`{metadata['commit']}` · {metadata['cpus']} logical CPUs · "
        f"{args.runs} runs per configuration",
        "Wall times are in milliseconds. Each output must pass its smoke test. "
        "The timing results are informational on shared runners.",
    ]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        specs = work / "specs"
        # Change only the final rustc command. This reuses the dependencies
        # and debug library from cargo test and always invokes the new shim.
        subprocess.run([
            sys.executable, "benches/capture.py", specs, "rust-qld-debug",
            "--smoke", "{out} --version", "cmd", "--", "sh", "-c",
            'cargo rustc --locked --all-features --bin qld -- '
            '"-Clink-arg=-B$QLD_BENCH_SHIM" -Clinker-features=-lld',
        ], check=True)
        replay = [
            sys.executable, "benches/run.py", specs, "rust-qld-debug",
            "--outdir", work / "links", "--no-sync",
        ]
        summary.append(run(
            *replay, "--linker", f"qld={qld}", "--linker", "gnu=ld.bfd",
            "--only", "qld,gnu", "--threads", "default,1,2,4",
            "--runs", str(args.runs), "--strict", "--json", results / "timings.json",
        ))
        summary.append(run(
            *replay, "--linker", f"qld={qld}", "--only", "qld", "--threads", "1,4",
            "--laps", "--runs", str(args.runs), "--strict", "--json", results / "stages.json",
        ))
        hashes = work / "hashes.json"
        summary.append(run(
            *replay, "--determinism", qld, "--det-threads", "1,2,4",
            "--strict", "--hashes", hashes,
        ))
        (results / "hashes.json").write_bytes(hashes.read_bytes())
        for title, unit, stage, patterns, sizes in [
            ("Relocatable ELF links", "sections", "placement",
             ("code", "mixed", "notes", "groups", "large-group"), (4000, 16000, 32000)),
            ("Mergeable records", "pairs", "placement", ("merge",), (65536, 1048576)),
            ("Garbage collection", "groups", "gc", ("gc",), (4000, 32000)),
            ("Version rules and dynamic lists", "symbols", "placement",
             ("versions", "dynamic-list"), (10000, 50000)),
            ("Identical code folding", "depth", "icf", ("chains",), (256, 4096)),
            ("Dynamic symbol lookup", "exports", "dynamic", EXPORTS, (10000, 50000)),
            ("Dynamic pointer relocations", "pointers", "layout", POINTERS, (65536, 262144)),
        ]:
            rows = []
            table = [
                f"| Pattern | {unit.title()} | Median (ms) | One thread with tracing (ms) "
                f"| {stage.title()} (ms) |",
                "| --- | ---: | ---: | ---: | ---: |",
            ]
            for pattern in patterns:
                for count in sizes:
                    wall, traced, duration = measure(qld, work, count, args.runs, pattern)
                    rows.append({
                        "pattern": pattern, unit: count, "median_ms": wall,
                        "traced_ms": traced, f"{stage}_ms": duration,
                    })
                    table.append(
                        f"| {pattern} | {count} | {wall:.2f} | {traced:.2f} | {duration:.2f} |"
                    )
            summary.extend([f"### {title}", "\n".join(table)])
            data = {"environment": metadata, "measurements": rows}
            (results / f"{unit}.json").write_text(json.dumps(data, indent=2) + "\n")
    report = "\n\n".join(summary) + "\n"
    (results / "summary.md").write_text(report)
    print(report, end="")


if __name__ == "__main__":
    main()
