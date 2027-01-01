#!/usr/bin/env python3
"""Replay captured links (see capture.py) with several linkers and time them.

Usage:
  run.py SPECS [NAME...] [--linker NAME=PATH ...] [--threads default,1,8,64]
         [--runs N] [--outdir DIR] [--json FILE] [--rusage-runs N]
         [--only LINKER,...] [--qld-args ARGS] [--strict] [--no-sync]
  run.py SPECS [NAME...] --determinism QLD [--det-threads 1,2,8,64]
         [--hashes FILE] [--strict]
  run.py SPECS [NAME...] --laps [--linker NAME=PATH ...] [--only qld,...]
         [--threads 16] [--runs N] [--perf PERF] [--json FILE] [--strict]

For every spec and every (linker, thread count) configuration, each link
is run N times (default 5). The configurations are interleaved run by run
(run 1 of every configuration, then run 2, ...), so a change in machine
load affects all of them alike. Before each run the previous output is
deleted and the file system synced (not with --no-sync), outside the
timing.

Each run records wall time, the load average (1 minute) just before it,
and, through wait4(), user+system CPU time and peak RSS of the linker
process. mold, wild and qld fork by default and return as soon as the
output is written, leaving the child to clean up; the child's CPU time and
RSS are not visible to wait4(), so for those linkers CPU and RSS come from
a separate `--no-fork` run (--rusage-runs, default 1) while wall time is
taken in their default mode. A linker name that starts with one of theirs
(`qld-base`, given with --linker and --only) counts as forking too.
The JSON report includes median kernel CPU time and minor and major
page fault counts. With --rusage-runs 0, missing resource measurements
for forking linkers are null.

After the timed runs, the output of every configuration is checked with
the spec's smoke command (`{out}` is replaced by the output path); a
configuration whose output fails it is reported as BROKEN. With --strict,
a broken link or failed smoke check makes the timing run exit nonzero
after printing the table and writing any requested JSON.

--determinism QLD links every spec with QLD at 1, 2, 8 and 64 threads
(--det-threads) and checks that the outputs are byte-identical (no timing).
With --hashes FILE, the output hashes are also compared with FILE, or
written to it only after a successful check if it does not exist. Existing
baselines must include every selected spec. Links run in private directories
under --outdir, retaining the original output basename for ELF versioning.
With --strict the output at every thread count must pass its smoke test.

--laps runs only qld-like linkers (names starting with "qld"), with
`--no-fork` and QLD_TIMING=1, interleaved like the timed runs, and reports
per configuration the minimum and median of each stage lap (the stage's
own time, from the cumulative `qld: STAGE: N ms` lines), of any
`qld-lap: NAME: N ms` line (a duration printed by instrumentation), of
wall and CPU time, and, with --perf PATH, the user-space instruction
count from `perf stat`. With --json, each timing row also contains
a `laps` array of per-run metrics in the units used in the stage table.
--strict runs the smoke command on each configuration's final output.
Stage laps and instruction counts vary much less
than wall time on a loaded machine.

Linker defaults: gnu=ld.bfd, lld, mold and wild from ~/.cache/qld-bench/tools
and the static LLVM tree, qld=target/release/qld. Thread flags: GNU ld has
none (only "default" is run); the others take `--threads=N`.
"""

import argparse
import errno
import hashlib
import json
import os
import re
import shlex
import statistics
import subprocess
import sys
import tempfile
import time

HOME = os.path.expanduser("~")
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LINKERS = {
    "gnu": "ld.bfd",
    "lld": f"{HOME}/.cache/qld-projects/build/llvm-23.1.1-static/bin/ld.lld",
    "mold": f"{HOME}/.cache/qld-bench/tools/mold/bin/mold",
    "wild": f"{HOME}/.cache/qld-bench/tools/wild/bin/wild",
    "qld": os.path.join(os.path.dirname(HERE), "target/release/qld"),
}
FORKING = ("mold", "wild", "qld")
# Options a replayed argv may carry that only change diagnostics or checks
# (not the output), and that some linkers reject.
STRIP = {"--color-diagnostics"}
STRIP_FOR = {
    "lld": {"--no-warn-rwx-segments"},
    "mold": {"--no-warn-rwx-segments", "--discard-none", "--orphan-handling=error"},
    "wild": {"--no-warn-rwx-segments", "--orphan-handling=error", "--discard-none"},
}


def load_specs(root, names):
    specs = []
    for name in names or sorted(os.listdir(root)):
        path = os.path.join(root, name, "link.json")
        if os.path.exists(path):
            with open(path) as f:
                specs.append(json.load(f))
        elif names:
            raise SystemExit(f"no spec {path}")
    if not specs:
        raise SystemExit(f"no link specs under {root}")
    return specs


def output_name(spec):
    # A shared object without a soname takes its base version name
    # from -o. Varying the suffix can create a false hash difference.
    name = os.path.basename(spec["args"][spec["output_index"]])
    if name in ("", ".", ".."):
        raise SystemExit(f"{spec['name']}: invalid output basename")
    return name


def output_paths(root, configs, spec):
    outputs = {}
    for i, config in enumerate(configs):
        directory = os.path.join(root, str(i))
        os.makedirs(directory, exist_ok=True)
        outputs[config] = os.path.join(directory, output_name(spec))
    return outputs


def argv_for(spec, kind, linker, threads, out, extra=()):
    args = list(spec["args"])
    args[spec["output_index"]] = out
    strip = STRIP | STRIP_FOR.get(kind, set())
    args = [a for a in args if a not in strip]
    if threads != "default":
        args.append(f"--threads={threads}")
    return [linker, *args, *extra]


def run_one(argv, cwd, env, prefix=0):
    try:
        return timed_link(argv, cwd, env)
    except OSError as error:
        if error.errno != errno.E2BIG:
            raise
    # A Chromium link can exceed ARG_MAX. Do not count preparing the
    # response file or the failed exec in the link time. If perf wraps
    # the linker, leave its arguments and the executable outside the file.
    start = prefix + 1
    with tempfile.NamedTemporaryFile(mode="w", errors="surrogateescape") as rsp:
        rsp.write(shlex.join(argv[start:]))
        rsp.flush()
        return timed_link([*argv[:start], "@" + rsp.name], cwd, env)


def timed_link(argv, cwd, env):
    load = os.getloadavg()[0]
    start = time.monotonic()
    with subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE) as proc:
        stderr = proc.stderr.read()
        _, status, usage = os.wait4(proc.pid, 0)
        wall = time.monotonic() - start
        proc.returncode = os.waitstatus_to_exitcode(status)
    return {
        "ok": proc.returncode == 0,
        "stderr": stderr.decode(errors="replace"),
        "wall": wall,
        "cpu": usage.ru_utime + usage.ru_stime,
        "sys": usage.ru_stime,
        "minflt": usage.ru_minflt,
        "majflt": usage.ru_majflt,
        # macOS reports bytes, Linux reports KiB.
        "rss_kib": usage.ru_maxrss // 1024 if sys.platform == "darwin" else usage.ru_maxrss,
        "load": load,
    }


def remove(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 24):
            h.update(chunk)
    return h.hexdigest()


def smoke(spec, out, env):
    cmd = spec["smoke"].replace("{out}", shlex.quote(out))
    try:
        r = subprocess.run(cmd, shell=True, cwd=spec["cwd"], env=env, capture_output=True, timeout=300)
    except subprocess.TimeoutExpired:
        sys.stderr.write(f"{spec['name']}: smoke check timed out after 300 seconds\n")
        return False
    if r.returncode:
        sys.stderr.write(f"{spec['name']}: smoke check failed\n")
        sys.stderr.buffer.write(r.stderr[-2000:])
        return False
    return True


def fmt_ms(s):
    return f"{s * 1000:.0f}" if s < 10 else f"{s:.1f}s"


def summarize(row, runs, usage, size):
    walls = [r["wall"] for r in runs]
    loads = [r["load"] for r in runs]
    for metric in ("cpu", "sys", "minflt", "majflt"):
        row[metric] = statistics.median(r[metric] for r in usage) if usage else None
    row.update(wall_min=min(walls), wall_median=statistics.median(walls),
               rss_kib=max((r["rss_kib"] for r in usage), default=None),
               size=size, load_min=min(loads), load_max=max(loads), walls=walls)


def write_results(path, results):
    if path:
        with open(path, "w") as f:
            json.dump(results, f, indent=1, allow_nan=False)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("specs")
    p.add_argument("names", nargs="*")
    p.add_argument("--linker", action="append", default=[])
    p.add_argument("--only", default="gnu,lld,mold,wild,qld")
    p.add_argument("--threads", default="default,1,8,64")
    p.add_argument("--runs", type=int, default=5)
    p.add_argument("--rusage-runs", type=int, default=1)
    p.add_argument("--outdir", default=f"{HOME}/.cache/qld-bench/out")
    p.add_argument("--json")
    p.add_argument("--determinism", metavar="QLD")
    p.add_argument("--det-threads", default="1,2,8,64")
    p.add_argument("--hashes", help="with --determinism: compare with (or, if absent, write) this file")
    p.add_argument("--qld-args", default="")
    p.add_argument("--laps", action="store_true")
    p.add_argument("--no-sync", action="store_true",
                   help="do not sync the file system before each run (on a slow or shared disk)")
    p.add_argument("--perf", help="with --laps: perf binary, to count instructions")
    p.add_argument("--strict", action="store_true",
                   help="exit unsuccessfully if a link or smoke check fails")
    o = p.parse_args()
    if o.determinism and (o.laps or o.json):
        p.error("--determinism uses --hashes and cannot be combined with --laps or --json")
    if o.hashes and not o.determinism:
        p.error("--hashes requires --determinism")
    if o.perf and not o.laps:
        p.error("--perf requires --laps")
    if o.runs < 1 or o.rusage_runs < 0:
        p.error("--runs must be positive and --rusage-runs nonnegative")
    o.outdir = os.path.abspath(o.outdir)
    if o.determinism and os.sep in o.determinism:
        o.determinism = os.path.abspath(o.determinism)

    linkers = dict(DEFAULT_LINKERS)
    for kv in o.linker:
        k, _, v = kv.partition("=")
        if not k or not v:
            p.error("--linker requires NAME=PATH")
        linkers[k] = os.path.abspath(v) if os.sep in v else v
    specs = load_specs(o.specs, o.names)
    os.makedirs(o.outdir, exist_ok=True)
    if len({spec["name"] for spec in specs}) != len(specs):
        p.error("select each benchmark only once")
    counts = (o.det_threads if o.determinism else o.threads).split(",")
    if len(set(counts)) != len(counts) or any(
        t != "default" and not re.fullmatch("[1-9][0-9]*", t) for t in counts
    ):
        p.error("thread counts must be unique positive integers or default")
    if not o.determinism:
        kinds = o.only.split(",")
        if len(set(kinds)) != len(kinds) or any(k not in linkers for k in kinds):
            p.error("--only requires unique configured linker names")
        if o.laps and not any(k.startswith("qld") for k in kinds):
            p.error("--laps requires at least one qld linker")
        if kinds == ["gnu"] and "default" not in counts:
            p.error("no configurations selected (GNU ld requires --threads default)")

    with tempfile.TemporaryDirectory(dir=o.outdir, prefix="replay-") as work:
        o.outdir = work
        return replay(o, linkers, specs)


def replay(o, linkers, specs):
    if o.determinism:
        failed = False
        expected = None
        if o.hashes and os.path.exists(o.hashes):
            with open(o.hashes) as f:
                expected = json.load(f)
            if not isinstance(expected, dict):
                raise SystemExit(f"{o.hashes}: expected a JSON object of output hashes")
        found = {}
        threads = " / ".join(o.det_threads.split(","))
        print(f"| benchmark | threads {threads} | sha256 | vs --hashes |\n| --- | --- | --- | --- |")
        for spec in specs:
            env = dict(os.environ, **spec.get("env", {}))
            sums = []
            for t in o.det_threads.split(","):
                out = os.path.join(o.outdir, output_name(spec))
                remove(out)
                r = run_one(argv_for(spec, "qld", o.determinism, t, out, shlex.split(o.qld_args)), spec["cwd"], env)
                if not r["ok"]:
                    sys.stderr.write(r["stderr"][-2000:])
                    raise SystemExit(f"{spec['name']}: qld failed at {t} threads")
                if not os.path.isfile(out):
                    raise SystemExit(f"{spec['name']}: no output at {t} threads")
                sums.append(digest(out))
                if o.strict and not smoke(spec, out, env):
                    raise SystemExit(f"{spec['name']}: smoke check failed at {t} threads")
                remove(out)
            same = len(set(sums)) == 1
            found[spec["name"]] = sums[0]
            versus = "-"
            if expected is not None:
                if spec["name"] not in expected:
                    versus = "MISSING"
                else:
                    versus = "same" if expected[spec["name"]] == sums[0] else "CHANGED"
            failed |= not same or versus in ("MISSING", "CHANGED")
            print(f"| {spec['name']} | {'identical' if same else 'DIFFER'} | {sums[0][:16]} | {versus} |",
                  flush=True)
        if o.hashes and expected is None and not failed:
            with open(o.hashes, "x") as f:
                json.dump(found, f, indent=1)
        return 1 if failed else 0

    if o.laps:
        return laps(o, linkers, specs)

    wanted = o.only.split(",")
    threads = o.threads.split(",")
    results = []
    print(f"load average before: {os.getloadavg()}", flush=True)
    for spec in specs:
        env = dict(os.environ, **spec.get("env", {}))
        configs = []
        for kind in wanted:
            for t in threads:
                if kind == "gnu" and t != "default":
                    continue
                configs.append((kind, t))
        cells = {c: {"runs": [], "rusage": [], "broken": None} for c in configs}

        outputs = output_paths(o.outdir, configs, spec)

        extra = {c: (shlex.split(o.qld_args) if c[0].startswith("qld") else []) for c in configs}
        for i in range(o.runs):
            for c in configs:
                cell = cells[c]
                if cell["broken"]:
                    continue
                out = outputs[c]
                remove(out)
                if not o.no_sync:
                    os.sync()
                r = run_one(argv_for(spec, c[0], linkers[c[0]], c[1], out, extra[c]), spec["cwd"], env)
                if not r["ok"]:
                    cell["broken"] = "link failed: " + r["stderr"].strip().splitlines()[-1] if r["stderr"].strip() else "link failed"
                    continue
                if not os.path.isfile(out):
                    cell["broken"] = "link returned success without an output"
                    continue
                cell["runs"].append(r)
        for c in configs:
            cell = cells[c]
            if cell["broken"]:
                continue
            out = outputs[c]
            cell["size"] = os.path.getsize(out)
            if not smoke(spec, out, env):
                cell["broken"] = "smoke check failed"
            elif c[0].startswith(FORKING):
                for _ in range(o.rusage_runs):
                    remove(out)
                    if not o.no_sync:
                        os.sync()
                    r = run_one(argv_for(spec, c[0], linkers[c[0]], c[1], out, [*extra[c], "--no-fork"]), spec["cwd"], env)
                    if r["ok"] and os.path.isfile(out):
                        cell["rusage"].append(r)
                    else:
                        cell["broken"] = "resource measurement failed"
                        break
            remove(out)

        print(f"\n### {spec['name']}\n")
        print("| linker | threads | wall min | wall median | CPU (median) | peak RSS | output | load avg |")
        print("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for c in configs:
            cell = cells[c]
            row = {"bench": spec["name"], "linker": c[0], "threads": c[1]}
            if cell["broken"]:
                row["broken"] = cell["broken"]
                print(f"| {c[0]} | {c[1]} | BROKEN: {cell['broken'][:80]} | | | | | |")
            else:
                usage = cell["rusage"] if c[0].startswith(FORKING) else cell["runs"]
                summarize(row, cell["runs"], usage, cell["size"])
                cpu_text = f"{row['cpu']:.2f}s" if usage else "-"
                rss_text = f"{row['rss_kib'] / 1024:.0f} MiB" if usage else "-"
                print(f"| {c[0]} | {c[1]} | {fmt_ms(row['wall_min'])} | {fmt_ms(row['wall_median'])} | "
                      f"{cpu_text} | {rss_text} | {cell['size'] / (1 << 20):.1f} MiB | "
                      f"{row['load_min']:.0f}–{row['load_max']:.0f} |", flush=True)
            results.append(row)
    print(f"\nload average after: {os.getloadavg()}")
    write_results(o.json, results)
    return int(o.strict and any("broken" in row for row in results))


LAP = re.compile(r"^qld: (.+): ([0-9]+(?:\.[0-9]+)?) ms$")
DURATION = re.compile(r"^qld-lap: (.+): ([0-9]+(?:\.[0-9]+)?) ms$")


def lap_values(stderr):
    """Convert cumulative clocks to durations and sum repeated substeps."""
    values = {}
    previous = {"link": 0.0, "lto": 0.0}
    for line in stderr.splitlines():
        if m := LAP.match(line):
            name, at = m.group(1), float(m.group(2))
            # The plugin has its own clock within resolution. Claims are
            # measured directly, independently of both cumulative clocks.
            if name.startswith("lto claims ("):
                values[name] = at
                continue
            clock = "lto" if name.startswith("lto ") else "link"
            values[name] = values.get(name, 0.0) + (at - previous[clock])
            previous[clock] = at
        elif m := DURATION.match(line):
            name = "· " + m.group(1)
            values[name] = values.get(name, 0.0) + float(m.group(2))
    return values


def laps(o, linkers, specs):
    """The --laps mode; see the module documentation."""
    results = []
    wanted = [k for k in o.only.split(",") if k.startswith("qld")]
    threads = o.threads.split(",")
    for spec in specs:
        env = dict(os.environ, **spec.get("env", {}), QLD_TIMING="1")
        configs = [(k, t) for k in wanted for t in threads]
        cells = {c: [] for c in configs}
        runs = {c: [] for c in configs}
        outputs = output_paths(o.outdir, configs, spec)
        for _ in range(o.runs):
            for c in configs:
                out = outputs[c]
                remove(out)
                if not o.no_sync:
                    os.sync()
                argv = argv_for(spec, c[0], linkers[c[0]], c[1], out, ["--no-fork", *shlex.split(o.qld_args)])
                stat = os.path.join(o.outdir, "perf-stat.csv")
                prefix = []
                if o.perf:
                    prefix = [o.perf, "stat", "-x", ",", "-e", "instructions:u", "-o", stat, "--"]
                r = run_one([*prefix, *argv], spec["cwd"], env, len(prefix))
                if not r["ok"]:
                    sys.stderr.write(r["stderr"][-2000:])
                    raise SystemExit(f"{spec['name']}: {c[0]} failed at {c[1]} threads")
                if not os.path.isfile(out):
                    raise SystemExit(f"{spec['name']}: {c[0]} produced no output at {c[1]} threads")
                values = lap_values(r["stderr"])
                if not values:
                    raise SystemExit(f"{spec['name']}: {c[0]} reported no stage timings")
                del r["stderr"]
                runs[c].append(r)
                values["wall"] = r["wall"] * 1000
                values["CPU"] = r["cpu"] * 1000
                values["CPU in the kernel"] = r["sys"] * 1000
                values["page faults (k)"] = r["minflt"] / 1000
                if o.perf:
                    with open(stat) as f:
                        for line in f:
                            fields = line.split(",")
                            if (len(fields) > 2 and fields[2].startswith("instructions")
                                    and fields[0].strip().isdigit()):
                                values["instructions (M)"] = float(fields[0]) / 1e6
                    if "instructions (M)" not in values:
                        raise SystemExit(f"{spec['name']}: perf reported no instruction count")
                cells[c].append(values)
        for c, out in outputs.items():
            row = {"bench": spec["name"], "linker": c[0], "threads": c[1], "laps": cells[c]}
            summarize(row, runs[c], runs[c], os.path.getsize(out))
            if o.strict and not smoke(spec, out, env):
                row["broken"] = "smoke check failed"
                print(f"{spec['name']}: {c[0]} failed at {c[1]} threads", file=sys.stderr)
            results.append(row)
            remove(out)
        print(f"\n### {spec['name']} (stage laps in ms, min / median of {o.runs}, `--no-fork`)\n")
        names = []
        for c in configs:
            for v in cells[c]:
                for k in v:
                    if k not in names:
                        names.append(k)
        print("| stage | " + " | ".join(f"{k} {t}" for k, t in configs) + " |")
        print("| --- |" + " --- |" * len(configs))
        for name in names:
            row = []
            for c in configs:
                xs = [v[name] for v in cells[c] if name in v]
                row.append(f"{min(xs):.1f} / {statistics.median(xs):.1f}" if xs else "-")
            print(f"| {name} | " + " | ".join(row) + " |", flush=True)
    write_results(o.json, results)
    return int(any("broken" in row for row in results))


if __name__ == "__main__":
    sys.exit(main())
