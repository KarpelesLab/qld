#!/usr/bin/env python3
"""Turn run.py --json results into markdown tables, one per benchmark.

Usage: report.py RESULTS.json... [--linkers gnu,lld,mold,wild,qldbase,qld]
                 [--threads default,1,8,64] [--label qldbase=before --label qld=after]

Rows follow the --linkers and --threads order; a benchmark measured in
several files (for example its thread counts in separate runs) is merged.
Without explicit filters all measured linkers and thread counts appear.
Use --baseline BEFORE.json AFTER.json to compare corresponding rows.
"""

import argparse
import json
import math


def fmt_ms(seconds):
    ms = seconds * 1000
    return f"{ms:.0f} ms" if ms < 10000 else f"{seconds:.2f} s"


def load_results(paths):
    rows = {}
    for path in paths:
        with open(path) as f:
            data = json.load(f)
        if not isinstance(data, list) or not data:
            raise ValueError(f"{path}: expected a nonempty run.py JSON array")
        for row in data:
            bench = rows.setdefault(row["bench"], {})
            key = row["linker"], str(row["threads"])
            if key in bench:
                raise ValueError(f"{path}: duplicate result for {row['bench']}, {key[0]}, {key[1]} threads")
            bench[key] = row
    return rows


def change(old, new):
    if old is None or new is None or not math.isfinite(old) or not math.isfinite(new):
        return "-"
    if old == new:
        return "0.0%"
    if not old:
        return "-"
    difference = new / old - 1
    return "0.0%" if abs(difference) < 0.0005 else f"{difference:+.1%}"


def comparison(before, after, linkers, counts, labels):
    print("| benchmark | linker | threads | median before | median after | wall Δ | CPU Δ | RSS Δ | minor faults Δ | output Δ |")
    print("|" + " --- |" * 10)
    for bench in dict.fromkeys([*before, *after]):
        for linker in linkers:
            for count in counts:
                key = linker, count
                old = before.get(bench, {}).get(key)
                new = after.get(bench, {}).get(key)
                if old is None and new is None:
                    continue
                cells = [bench, labels.get(linker, linker), count]
                for row in (old, new):
                    if row is None:
                        cells.append("missing")
                    elif "broken" in row:
                        cells.append("fails")
                    else:
                        cells.append(fmt_ms(row["wall_median"]))
                if old and new and "broken" not in old and "broken" not in new:
                    metrics = ("wall_median", "cpu", "rss_kib", "minflt", "size")
                    cells.extend(change(old.get(m), new.get(m)) for m in metrics)
                else:
                    cells.extend(["-"] * 5)
                print("| " + " | ".join(cells) + " |")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("results", nargs="+")
    p.add_argument("--linkers", help="comma-separated linker names in display order")
    p.add_argument("--threads", help="comma-separated thread counts in display order")
    p.add_argument("--baseline", action="append", help="compare with earlier run.py results (repeatable)")
    p.add_argument("--label", action="append", default=[])
    p.add_argument("--compact", action="store_true",
                   help="one table: a row per benchmark and thread count, a column per linker (min wall)")
    p.add_argument("--resources", action="store_true",
                   help="add kernel CPU and minor and major page faults to the full tables")
    o = p.parse_intermixed_args()
    if (o.compact and o.resources) or (o.baseline and (o.compact or o.resources)):
        p.error("select only one of --compact, --resources or --baseline")
    try:
        labels = dict(kv.split("=", 1) for kv in o.label)
        rows = load_results(o.results)
        before = load_results(o.baseline or [])
        keys = {k for group in (rows, before) for b in group.values() for k in b}
        known = ["gnu", "lld", "mold", "wild", "qldbase", "qld"]
        names = {name for name, _ in keys}
        linkers = o.linkers.split(",") if o.linkers else (
            [name for name in known if name in names] + sorted(names.difference(known)))
        counts = o.threads.split(",") if o.threads else sorted(
            {t for _, t in keys}, key=lambda t: 0 if t == "default" else int(t))
    except (OSError, ValueError, KeyError, TypeError) as error:
        p.error(str(error))
    if o.baseline:
        return comparison(before, rows, linkers, counts, labels)
    if o.compact:
        print("| benchmark | threads | " + " | ".join(labels.get(l, l) for l in linkers) + " |")
        print("| --- | --- |" + " --- |" * len(linkers))
        for bench in rows:
            for threads in counts:
                cells = []
                for linker in linkers:
                    row = rows[bench].get((linker, threads))
                    if row is None:
                        cells.append("")
                    elif "broken" in row:
                        cells.append("fails")
                    else:
                        cells.append(fmt_ms(row["wall_min"]))
                if any(cells):
                    print(f"| {bench} | {threads} | " + " | ".join(cells) + " |")
        return
    for bench in rows:
        print(f"\n### {bench}\n")
        extra = " kernel CPU | minor faults | major faults |" if o.resources else ""
        print("| linker | threads | wall min | wall median | CPU | peak RSS | output | load |" + extra)
        print("|" + " --- |" * (11 if o.resources else 8))
        for linker in linkers:
            for threads in counts:
                row = rows[bench].get((linker, threads))
                if row is None:
                    continue
                name = labels.get(linker, linker)
                if "broken" in row:
                    reason = row["broken"].replace("|", "/")[:70]
                    print(f"| {name} | {threads} | fails: {reason} |" + " |" * (8 if o.resources else 5))
                    continue
                cpu = f"{row['cpu']:.2f} s" if row.get("cpu") is not None else "-"
                rss = f"{row['rss_kib'] / 1024:.0f} MiB" if row.get("rss_kib") is not None else "-"
                values = ""
                if o.resources:
                    kernel = fmt_ms(row["sys"]) if row.get("sys") is not None else "-"
                    minor = row.get("minflt")
                    major = row.get("majflt")
                    values = f" {kernel} | {minor if minor is not None else '-'} | {major if major is not None else '-'} |"
                print(
                    f"| {name} | {threads} | {fmt_ms(row['wall_min'])} | {fmt_ms(row['wall_median'])} "
                    f"| {cpu} | {rss} "
                    f"| {row['size'] / (1 << 20):.1f} MiB | {row['load_min']:.0f}–{row['load_max']:.0f} |"
                    + values
                )


if __name__ == "__main__":
    main()
