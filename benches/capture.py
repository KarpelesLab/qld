#!/usr/bin/env python3
"""Capture a link as a replayable benchmark spec.

A spec is a directory `SPECS/NAME/` holding `link.json`:

    {"name": ..., "cwd": ..., "args": [...], "output_index": N,
     "smoke": "shell command with {out}", "env": {...}}

`args` is the linker argv (without argv[0]) with response files expanded;
`args[output_index]` is the `-o` value, which `run.py` replaces with a path
of its own. The link is replayed in `cwd`, from the build tree's own inputs,
so the tree must stay in place. Inputs that live under a temporary directory
(rustc's `symbols.o`, response files) are copied into the spec directory.

Usage:

  capture.py SPECS NAME --smoke CMD ninja BUILD_DIR TARGET
      Runs the last command of `ninja -t commands TARGET` in BUILD_DIR with
      the linker replaced by a capturing shim (`-fuse-ld=` for clang,
      `-B` for gcc). Nothing is linked.

  capture.py SPECS NAME --smoke CMD clang-ninja BUILD_DIR TARGET
      Reads the Ninja link rule with expanded response files. Clang -###
      prints the linker invocation without running GN or CMake wrappers.

  capture.py SPECS NAME --smoke CMD make BUILD_DIR TARGET OBJECT
      Uses make -n -W OBJECT V=1 TARGET to find the driver command that
      would relink TARGET. Runs only that compiler command with the shim.

  capture.py SPECS NAME --smoke CMD cmd -- COMMAND...
      Runs COMMAND with `QLD_BENCH_SHIM` set to the shim's directory, for
      builds that can be pointed at it (e.g. cargo with
      `-C link-arg=-B$QLD_BENCH_SHIM`). Every link is also done with GNU ld
      so that the build can go on; the last link is kept.

  capture.py SPECS NAME --smoke CMD live -- ARG...
      Records the current link before the real linker runs. Expands
      response files and keeps temporary inputs (including rustc's
      --version-script) just like the capturing shim.

  capture.py SPECS NAME --smoke CMD argv --cwd DIR -- ARG...
      Records a linker argv directly (e.g. from a build log).
"""

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

SHIM = r'''#!/usr/bin/env python3
import json, os, re, shlex, shutil, sys, tempfile
spec = os.environ["QLD_BENCH_CAPTURE"]
tmp = os.path.realpath(tempfile.gettempdir())
copied = os.path.dirname(spec)

def expand(args):
    out = []
    for a in args:
        if a.startswith("@") and os.path.isfile(a[1:]):
            with open(a[1:], encoding="utf-8", errors="surrogateescape") as f:
                out.extend(expand(shlex.split(f.read())))
        else:
            out.append(a)
    return out

def keep(a):
    if a.startswith(("--version-script=", "--dynamic-list=", "--retain-symbols-file=")):
        key, _, value = a.partition("=")
        return key + "=" + keep(value)
    # Temporary inputs do not outlive the build; keep a copy.
    p = os.path.realpath(a)
    # rustc deletes its codegen-unit objects and its temporary directory
    # (`rustcXXXXXX/symbols.o`, next to the output) after the link.
    rustc_tmp = re.search(r"/rustc[A-Za-z0-9]{6,}/", p)
    if os.path.isfile(p) and (p.startswith(tmp + os.sep) or p.endswith(".rcgu.o") or rustc_tmp):
        os.makedirs(copied, exist_ok=True)
        dst = os.path.join(copied, str(next(sequence)) + "-" + os.path.basename(p))
        shutil.copyfile(p, dst)
        return dst
    return a

args = expand(sys.argv[1:])
if any(a in ("-v", "--version", "-V") for a in args) and "-o" not in args:
    os.execvp("ld.bfd", ["ld.bfd", *sys.argv[1:]])
idx = [i + 1 for i, a in enumerate(args[:-1]) if a == "-o"]
if not idx:
    sys.exit("qld-bench shim: no -o in link")
# In a multi-link build each driver owns its temporary inputs. A successful
# link publishes a complete spec, even when other drivers run in parallel.
os.makedirs(copied, exist_ok=True)
copied = tempfile.mkdtemp(dir=copied)
sequence = iter(range(len(args)))
args = [keep(a) if i not in idx else a for i, a in enumerate(args)]
with open(os.path.join(copied, "capture.json"), "w") as f:
    json.dump({"cwd": os.getcwd(), "args": args, "output_index": idx[-1]}, f, indent=1)
os.replace(f.name, spec)
real = os.environ.get("QLD_BENCH_REAL_LD")
if real:
    os.execvp(real, [real, *sys.argv[1:]])
'''


def write_shim(directory):
    path = os.path.join(directory, "ld")
    with open(path, "w") as f:
        f.write(SHIM)
    os.chmod(path, 0o755)
    for alias in ("ld.bfd", "ld.lld", "ld.gold", "ld.mold"):
        link = os.path.join(directory, alias)
        if not os.path.exists(link):
            os.symlink("ld", link)
    return path


def make_link(build, target, obj, shimdir):
    """Pick the driver line from GNU make's dry run without running its other recipes."""
    output = subprocess.run(["make", "-n", "-W", obj, "V=1", target], cwd=build,
                            check=True, text=True, stdout=subprocess.PIPE).stdout
    for line in reversed(output.splitlines()):
        if "-o" not in line:
            continue
        words = shlex.split(line)
        if not any(a == "-o" and b == target for a, b in zip(words, words[1:])):
            continue
        if os.path.basename(words[0]) not in ("gcc", "g++", "cc", "c++", "clang", "clang++"):
            raise SystemExit(f"expected a compiler driver for {target}, got {words[0]}")
        return [words[0], f"-B{shimdir}", *words[1:]]
    raise SystemExit(f"no driver command for {target} in make's dry run")


def driver_words(line):
    # shlex keeps the backslash in "\$ORIGIN". Both CMake and Clang
    # escape dollar signs this way. Keep single-quoted paths literal
    # and leave escaped backslashes and quotes to shlex.
    if "\\$" in line:
        def unescape(match):
            text = match[0]
            if text.startswith('"'):
                return re.sub(r'\\(.)', lambda m: "$" if m[1] == "$" else m[0], text)
            return text
        line = re.sub(r"""'[^']*'|"(?:[^"\\]|\\.)*"|\\.""", unescape, line)
    return shlex.split(line)


def clang_ninja_link(build, target):
    """Ask Ninja to expand its own rspfile and Clang to print the link.

    This also works with GN's gcc_link_wrapper.py. Running that wrapper
    would strip, rename or replace files in the existing build.
    """
    build = os.path.abspath(build)

    def ninja(*args):
        return subprocess.run(["ninja", "-t", *args], cwd=build, check=True,
                              stdout=subprocess.PIPE, text=True).stdout

    rule = re.search(r"^  input: (.+)$", ninja("query", target), re.MULTILINE)
    if not rule or rule[1] == "phony":
        raise SystemExit(f"expected a concrete Ninja link target, got {target}")
    # Restrict compdb to one rule. Asking for every compile command can
    # produce gigabytes of JSON on a browser build.
    target = os.path.normpath(target)
    entries = json.loads(ninja("compdb", "-x", rule[1]))
    command = next((entry["command"] for entry in entries
                    if os.path.normpath(entry["output"]) == target), None)
    if not command:
        raise SystemExit(f"no link rule for {target} in Ninja compilation database")
    words = driver_words(command)
    driver = next((i for i, word in enumerate(words)
                   if re.fullmatch(r"clang(?:\+\+)?(?:-[0-9]+)?", os.path.basename(word))), None)
    if driver is None:
        raise SystemExit(f"no Clang driver in command for {target}")
    args = []
    for word in words[driver + 1:]:
        if word in ("&&", "||", ";", "|"):
            break
        args.append(word)
    if not any(a == "-o" and os.path.normpath(b) == target for a, b in zip(args, args[1:])):
        raise SystemExit(f"expected Clang -o {target}")
    # Keep the compiler command below the OS argument size limit too.
    with tempfile.NamedTemporaryFile(mode="w") as rsp:
        rsp.write(shlex.join(args))
        rsp.flush()
        result = subprocess.run([words[driver], "-###", "@" + rsp.name], cwd=build,
                                text=True, stderr=subprocess.PIPE)
    if result.returncode:
        diagnostics = [line for line in result.stderr.splitlines() if "error:" in line]
        raise SystemExit(f"Clang failed for {target}: " +
                         "\n".join(diagnostics or [result.stderr])[-1000:].strip())
    for line in reversed(result.stderr.splitlines()):
        if not line.lstrip().startswith('"'):
            continue
        command = driver_words(line)
        if not command or "-cc1" in command:
            continue
        args = command[1:]
        for i, (key, value) in enumerate(zip(args, args[1:])):
            if key != "-o" or os.path.normpath(value) != target:
                continue
            if args.count("-o") != 1:
                raise SystemExit(f"ambiguous linker output for {target}")
            if any(a.startswith("@") for a in args):
                raise SystemExit(f"unexpanded linker response file for {target}")
            if any(a.startswith(("-Map", "--Map", "--dependency-file", "--reproduce",
                                 "--time-trace", "--thinlto-cache-dir")) for a in args):
                raise SystemExit(f"disable linker side outputs before capturing {target}")
            return {"cwd": build, "args": args, "output_index": i + 1}
    raise SystemExit(f"no Clang link for {target}: {result.stderr[-1000:].strip()}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("specs")
    p.add_argument("name")
    p.add_argument("--smoke", required=True, help="shell command checking {out}")
    p.add_argument("--env", action="append", default=[], help="KEY=VALUE for the replayed link")
    sub = p.add_subparsers(dest="mode", required=True)
    for mode in ("ninja", "clang-ninja"):
        n = sub.add_parser(mode)
        n.add_argument("build")
        n.add_argument("target")
    m = sub.add_parser("make")
    m.add_argument("build")
    m.add_argument("target")
    m.add_argument("object")
    c = sub.add_parser("cmd")
    c.add_argument("command", nargs=argparse.REMAINDER)
    live = sub.add_parser("live")
    live.add_argument("args", nargs=argparse.REMAINDER)
    a = sub.add_parser("argv")
    a.add_argument("--cwd", required=True)
    a.add_argument("args", nargs=argparse.REMAINDER)
    o = p.parse_args()

    if any("=" not in kv or kv.startswith("=") for kv in o.env):
        p.error("--env requires KEY=VALUE")
    specdir = os.path.abspath(os.path.join(o.specs, o.name))
    os.makedirs(specdir, exist_ok=True)
    inputs = os.path.join(specdir, "inputs")
    os.makedirs(inputs, exist_ok=True)
    destination = os.path.join(specdir, "link.json")
    previous = None
    if os.path.isfile(destination):
        with open(destination) as f:
            previous = json.load(f).get("capture_id")

    # Each capture owns its input directory. Publish its manifest only
    # after the driver has succeeded and all temporary inputs are safe.
    stage = tempfile.mkdtemp(dir=inputs, prefix="capture-")
    keep = False
    try:
        spec = capture(o, stage)
        with os.scandir(stage) as entries:
            for entry in entries:
                if entry.is_dir() and not any(entry.path + os.sep in a for a in spec["args"]):
                    shutil.rmtree(entry.path)
        if os.listdir(stage):
            spec["capture_id"] = os.path.basename(stage)
        manifest = os.path.join(stage, "link.json")
        with open(manifest, "w") as f:
            json.dump(spec, f, indent=1)
        os.replace(manifest, destination)
        keep = "capture_id" in spec
    except (subprocess.CalledProcessError, OSError, ValueError) as error:
        raise SystemExit(str(error)) from None
    finally:
        if not keep:
            shutil.rmtree(stage, ignore_errors=True)
    # Never sweep arbitrary subdirectories of a user-supplied specs path.
    if (isinstance(previous, str) and re.fullmatch(r"capture-[a-z0-9_]+", previous)
            and previous != os.path.basename(stage)):
        shutil.rmtree(os.path.join(inputs, previous), ignore_errors=True)
    print(f"{o.name}: {len(spec['args'])} args, cwd {spec['cwd']}, output {spec['args'][spec['output_index']]}")


def capture(o, stage):
    raw = os.path.join(stage, "captured.json")
    if o.mode in ("argv", "live"):
        args = o.args[1:] if o.args[:1] == ["--"] else o.args
    if o.mode == "clang-ninja":
        spec = clang_ninja_link(o.build, o.target)
        with open(raw, "w") as f:
            json.dump(spec, f)
    elif o.mode == "argv":
        idx = [i + 1 for i, x in enumerate(args[:-1]) if x == "-o"]
        if not idx:
            raise SystemExit("argv capture needs -o OUTPUT")
        with open(raw, "w") as f:
            json.dump({"cwd": os.path.abspath(o.cwd), "args": args, "output_index": idx[-1]}, f)
    else:
        with tempfile.TemporaryDirectory() as shimdir:
            shim = write_shim(shimdir)
            env = dict(os.environ, QLD_BENCH_CAPTURE=raw, QLD_BENCH_SHIM=shimdir)
            if o.mode == "cmd":
                # Earlier links (build scripts) must produce working outputs.
                env["QLD_BENCH_REAL_LD"] = "ld.bfd"
            if o.mode == "live":
                subprocess.run([shim, *args], env=env, check=True)
            elif o.mode == "make":
                command = make_link(o.build, o.target, o.object, shimdir)
                subprocess.run(command, cwd=o.build, env=env, check=True)
            elif o.mode == "ninja":
                cmds = subprocess.run(["ninja", "-C", o.build, "-t", "commands", o.target],
                                      check=True, capture_output=True, text=True).stdout
                if not cmds.strip():
                    raise SystemExit(f"no command for Ninja target {o.target}")
                cmd = cmds.strip().splitlines()[-1]
                if re.search(r"-fuse-ld=\S+", cmd):
                    cmd = re.sub(r"-fuse-ld=\S+", f"-fuse-ld={shim}", cmd)
                else:
                    cmd = cmd.replace(" -o ", f" -B{shimdir} -o ", 1)
                subprocess.run(cmd, shell=True, cwd=o.build, env=env, check=True)
            else:
                command = o.command[1:] if o.command[:1] == ["--"] else o.command
                subprocess.run(command, env=env, check=True)
    if not os.path.exists(raw):
        raise SystemExit("no link was captured")
    with open(raw) as f:
        spec = json.load(f)
    os.remove(raw)
    spec["name"] = o.name
    spec["smoke"] = o.smoke
    spec["env"] = dict(kv.split("=", 1) for kv in o.env)
    return spec


if __name__ == "__main__":
    sys.exit(main())
