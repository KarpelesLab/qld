#!/usr/bin/env python3
"""Compare rebuilt Debian packages with the distribution's own (debian.sh).

Usage: debian-compare.py BUILD OUT [qld|gnu [REF]]

BUILD/archive/deb (or REF) holds the archive's .deb files, OUT the rebuilt ones and
BUILD/source the build tree. For every package both have, prints:

  file:    files only one of the two has
  depends: a different Depends or Pre-Depends (which dpkg-shlibdeps makes
           from DT_NEEDED and the symbol versions)
  symbols: a different DEBIAN/symbols or shlibs file (dpkg-gensymbols)
  dynsym, dynamic: as in elfdiff.py, for every ELF file
  hardening: PIE, RELRO, BIND_NOW, stack permissions, CET/BTI properties
  debug:   a missing build ID or detached debug file (dh_strip)
  linker:  an ELF file whose detached debug file, which keeps .comment, does
           not say "Linker: qld" (stripped files have no .comment)

and ends with totals. Exit status 1 when anything differs.
"""

import collections
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elfdiff  # noqa: E402


def run(*args):
    return subprocess.run(args, capture_output=True, text=True, errors="replace").stdout


def name_of(deb):
    return os.path.basename(deb).split("_")[0]


def unpack(deb, where):
    os.makedirs(where)
    # The host may not have dpkg; an .deb is an ar archive of tar files.
    members = run("ar", "t", deb).split()
    for prefix, sub in (("control.tar", "DEBIAN"), ("data.tar", "data")):
        member = next(m for m in members if m.startswith(prefix))
        os.makedirs(os.path.join(where, sub))
        ar = subprocess.Popen(["ar", "p", deb, member], stdout=subprocess.PIPE)
        how = {"zst": "--zstd", "xz": "--xz", "gz": "--gzip"}.get(member.split(".")[-1])
        cmd = ["tar", "-x", "--no-same-owner", "--no-same-permissions", "-C", os.path.join(where, sub)]
        subprocess.run(cmd + ([how] if how else []), stdin=ar.stdout, check=True)
        ar.wait()


def files(root):
    out = {}
    for base, dirs, names in os.walk(root):
        for n in names + [d for d in dirs if os.path.islink(os.path.join(base, d))]:
            p = os.path.join(base, n)
            # Ubuntu's builders move translations to language packs, and drop
            # changelogs that another package of the same source has.
            if (n.endswith(".mo") and "/LC_MESSAGES" in base) or re.fullmatch(r"(?i)change(s|log)(\.\d+)?(\.html|\.Debian)?\.gz", n):
                continue
            out[os.path.relpath(p, root)] = p
    return out


def is_elf(path):
    if os.path.islink(path) or not os.path.isfile(path):
        return False
    with open(path, "rb") as f:
        head = f.read(18)
    return head[:4] == b"\x7fELF" and (head[16] in (2, 3) or head[17] in (2, 3))


def hardening(path):
    segs = run("readelf", "-W", "-l", path)
    dyn = run("readelf", "-W", "-d", path)
    notes = run("readelf", "-W", "-n", path)
    out = {f"type {t}" for t in re.findall(r"Elf file type is (\w+)", segs)}
    if "GNU_RELRO" in segs:
        out.add("relro")
    if re.search(r"BIND_NOW|FLAGS_1.*\bNOW\b", dyn):
        out.add("bindnow")
    m = re.search(r"GNU_STACK.*?0x\S+\s+(\w+(?: \w)*)\s+0x\w+$", segs, re.M)
    out.add("stack " + (m.group(1).split("  ")[-1] if m else "missing"))
    if re.search(r"^\s*LOAD\s.*\sRWE\s", segs, re.M):
        out.add("writable and executable segment")
    m = re.search(r"Properties: (.*)", notes)
    if m:
        # The x86 "ISA needed" note depends on the C library's start files.
        out |= {f"property {p.strip()}" for p in re.split(r", (?=x86|AArch|<)", m.group(1)) if "ISA" not in p}
    return collections.Counter(f"hardening: {x}" for x in out)


def build_id(path):
    m = re.search(r"Build ID: (\w+)", run("readelf", "-n", path))
    return m.group(1) if m else None


def fields(control):
    text = open(control, errors="replace").read()
    out = {}
    for f in ("Depends", "Pre-Depends"):
        m = re.search(rf"^{f}: (.*)$", text, re.M)
        out[f] = sorted(m.group(1).split(", ")) if m else []
    return out


def generalize(path):
    """A path without the parts that name the build (build IDs)."""
    return re.sub(r"\.build-id/.*", ".build-id/*", path)


def main():
    build, out = sys.argv[1:3]
    linker = (sys.argv[3:] or ["qld"])[0]
    ours = {name_of(d): os.path.join(out, d) for d in sorted(os.listdir(out)) if d.endswith((".deb", ".ddeb"))}
    archive = (sys.argv[4:] or [os.path.join(build, "archive", "deb")])[0]
    theirs = {name_of(d): os.path.join(archive, d) for d in sorted(os.listdir(archive)) if d.endswith(".deb")}
    differs = elfs = compared = size_ours = size_theirs = 0
    with tempfile.TemporaryDirectory(dir=build) as tmp:
        debug = {}
        for name, deb in ours.items():
            if name.endswith("-dbgsym"):
                unpack(deb, os.path.join(tmp, "dbg", name))
                for f, p in files(os.path.join(tmp, "dbg", name, "data")).items():
                    m = re.search(r"\.build-id/(\w\w)/(\w+)\.debug$", f)
                    if m and ".debug_info" in run("readelf", "-W", "-S", p):
                        comment = run("readelf", "-p", ".comment", p)
                        debug[m.group(1) + m.group(2)] = "Linker: qld" in comment
        for name, deb in ours.items():
            if name.endswith("-dbgsym"):
                continue
            lines = []
            mine = os.path.join(tmp, "new")
            unpack(deb, mine)
            new = files(os.path.join(mine, "data"))
            elf = [f for f, p in new.items() if is_elf(p)]
            elfs += len(elf)
            for f in elf:
                bid = build_id(new[f])
                if not bid:
                    lines.append(f"debug: {f}: no build ID")
                elif debug and bid not in debug:
                    lines.append(f"debug: {f}: no detached debug info")
                elif debug and not debug[bid] and linker == "qld":
                    lines.append(f"linker: {f}: not linked by qld")
            if name not in theirs:
                lines.append("not in the archive, not compared")
            else:
                ref = os.path.join(tmp, "ref")
                unpack(theirs[name], ref)
                old = files(os.path.join(ref, "data"))
                a = {generalize(f) for f in old}
                b = {generalize(f) for f in new}
                lines += [f"file: - {f}" for f in sorted(a - b)] + [f"file: + {f}" for f in sorted(b - a)]
                fa, fb = (fields(os.path.join(r, "DEBIAN", "control")) for r in (ref, mine))
                for f in fa:
                    for d in sorted(set(fa[f]) ^ set(fb[f])):
                        lines.append(f"depends: {'-' if d in fa[f] else '+'} {f} {d}")
                for f in ("symbols", "shlibs"):
                    pa, pb = (os.path.join(r, "DEBIAN", f) for r in (ref, mine))
                    ta, tb = (open(p).read().splitlines() if os.path.exists(p) else [] for p in (pa, pb))
                    lines += [f"{f}: - {x}" for x in ta if x not in tb] + [f"{f}: + {x}" for x in tb if x not in ta]
                for f in elf:
                    if f not in old or not is_elf(old[f]):
                        continue
                    compared += 1
                    size_ours += os.path.getsize(new[f])
                    size_theirs += os.path.getsize(old[f])
                    for kind in (elfdiff.dynsym, elfdiff.dynamic, hardening):
                        x, y = kind(old[f]), kind(new[f])
                        for k in sorted(set(x) | set(y)):
                            # GNU ld exports useless section symbols on some
                            # architectures (AArch64, ARM, ...).
                            if x[k] != y[k] and " SECTION LOCAL " not in k:
                                lines.append(f"{f}: {'-' if x[k] > y[k] else '+'} {k}")
                subprocess.run(["rm", "-rf", ref], check=True)
            subprocess.run(["rm", "-rf", mine], check=True)
            if lines:
                differs += 1
                print(f"== {name}")
                for line in lines:
                    print(f"  {line}")
    print(
        f"total: {elfs} ELF files, {compared} compared with the archive's, {differs} packages differ,"
        f" size {size_ours} against {size_theirs} bytes, {len(debug)} detached debug files,"
        f" {sum(debug.values())} of them linked by qld"
    )
    return 1 if differs else 0


if __name__ == "__main__":
    sys.exit(main())
