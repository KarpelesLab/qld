"""Offline checks for capture and replay. Run with python3 benches/test_capture.py."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import run

HERE = Path(__file__).resolve().parent


class BenchTools(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="qld checks ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.tree = self.root / "build"
        self.tree.mkdir()

    def capture(self, *args):
        subprocess.run([sys.executable, HERE / "capture.py", "../specs", "sample",
                        "--smoke", "test -s {out}", *args], cwd=self.tree, check=True,
                       env=dict(os.environ, TMPDIR=str(self.tree)), capture_output=True)
        return json.loads((self.root / "specs/sample/link.json").read_text())

    def test_live_inputs_survive_the_driver(self):
        (self.tree / "link.rsp").write_text('"my input.o" --version-script=list -o old.so')
        (self.tree / "my input.o").write_bytes(b"object")
        (self.tree / "list").write_bytes(b"script")
        (self.tree / "old.so").write_bytes(b"old")
        spec = self.capture("live", "--", "@link.rsp")
        self.assertEqual(spec["args"][spec["output_index"]], "old.so")
        for path in self.tree.iterdir():
            path.unlink()
        self.assertEqual(Path(spec["args"][0]).read_bytes(), b"object")
        self.assertEqual(Path(spec["args"][1].split("=", 1)[1]).read_bytes(), b"script")
        self.assertEqual(len(list((self.root / "specs/sample").rglob("*-old.so"))), 0)

    def test_failed_recapture_preserves_previous_inputs(self):
        obj = self.tree / "old.o"
        obj.write_bytes(b"previous")
        saved = self.capture("live", "--", "-o", "out", "old.o")
        previous = Path(saved["args"][-1])
        obj.unlink()
        for args in [("argv", "--cwd", ".", "--", "input.o"),
                     ("live", "--", "input.o"),
                     ("cmd", "--", sys.executable, "-c", "pass")]:
            with self.assertRaises(subprocess.CalledProcessError) as error:
                self.capture(*args)
            self.assertNotIn(b"Traceback", error.exception.stderr)
            self.assertEqual(json.loads((self.root / "specs/sample/link.json").read_text()), saved)
            self.assertEqual(previous.read_bytes(), b"previous")
        obj.write_bytes(b"replacement")
        current = self.capture("live", "--", "-o", "out", "old.o")
        self.assertEqual(Path(current["args"][-1]).read_bytes(), b"replacement")
        self.assertFalse(previous.exists())

    @unittest.skipUnless(shutil.which("ninja") and shutil.which("clang"), "needs Ninja and Clang")
    def test_clang_ninja_with_wrapper_and_response_file(self):
        (self.tree / "NEVER.py").write_text("open('ran', 'w').close()\n")
        (self.tree / "chrome").write_bytes(b"original")
        (self.tree / "chrome.rsp").write_text("stale")
        (self.tree / "with spaces.o").touch()
        rule = r'''rule link
  command = python3 NEVER.py --output=$out -- clang -o $out -Wl,-rpath,"\$$ORIGIN/lib" @$out.rsp && touch ran
  rspfile = $out.rsp
  rspfile_content = $in
build ./chrome: link with$ spaces.o
build browser: phony chrome
'''
        ninja = self.tree / "build.ninja"
        ninja.write_text(rule)
        spec = self.capture("clang-ninja", ".", "chrome")
        self.assertEqual(spec["cwd"], str(self.tree))
        self.assertEqual(Path(spec["args"][spec["output_index"]]), Path("chrome"))
        self.assertIn("with spaces.o", spec["args"])
        self.assertIn("$ORIGIN/lib", spec["args"])
        self.assertFalse(any(arg.startswith("@") for arg in spec["args"]))
        for target, change, expected in [
            ("browser", "clang", b"concrete Ninja link"),
            ("chrome", "gcc", b"no Clang driver"),
            ("chrome", "/missing/clang", b"No such file"),
            ("chrome", "clang -invalid-flag-for-capture", b"Clang failed"),
            ("chrome", "clang -Wl,-Map,chrome.map", b"side outputs"),
        ]:
            ninja.write_text(rule.replace("clang", change))
            with self.assertRaises(subprocess.CalledProcessError) as error:
                self.capture("clang-ninja", ".", target)
            self.assertIn(expected, error.exception.stderr)
            self.assertNotIn(b"Traceback", error.exception.stderr)
            self.assertEqual(json.loads((self.root / "specs/sample/link.json").read_text()), spec)
        self.assertFalse((self.tree / "ran").exists())
        self.assertEqual((self.tree / "chrome").read_bytes(), b"original")
        self.assertEqual((self.tree / "chrome.rsp").read_text(), "stale")

    def test_replay_oversize_arguments(self):
        driver = self.tree / "driver"
        driver.write_text(f"#!{sys.executable}\n" + r'''
import json, shlex, sys
from pathlib import Path
assert len(sys.argv) == 2 and sys.argv[1].startswith("@")
path = Path(sys.argv[1][1:])
Path("replay").write_text(json.dumps([str(path), shlex.split(path.read_text())]))
''')
        driver.chmod(0o755)
        args = ["x" * 512] * (1 + os.sysconf("SC_ARG_MAX") // 512)
        args += ["-o", "out file", "it's\\here", ""]
        for prefix in ([], ["sh", "-c", 'exec "$@"', "perf"]):
            result = run.run_one([*prefix, str(driver), *args], self.tree, os.environ, len(prefix))
            self.assertTrue(result["ok"], result["stderr"])
            path, got = json.loads((self.tree / "replay").read_text())
            self.assertEqual(got, args)
            self.assertFalse(Path(path).exists())

    def test_determinism_preserves_the_output_name_and_checks_the_baseline(self):
        self.capture("argv", "--cwd", ".", "--", "-o", "sub/lib example.so")
        driver = self.root / "driver"
        driver.write_text('#!/bin/sh\nbasename "$2" > "$2"\n')
        driver.chmod(0o755)
        baseline = self.root / "hashes.json"
        outputs = self.root / "output"
        outputs.mkdir()
        original = outputs / "sample.det1"
        original.write_bytes(b"previous result")
        cmd = [sys.executable, HERE / "run.py", "specs", "--outdir", outputs,
               "--determinism", "./driver", "--det-threads", "1,2", "--hashes", baseline]

        def check(code, message):
            result = subprocess.run(cmd, cwd=self.root, text=True, capture_output=True)
            self.assertEqual(result.returncode, code, result.stderr + result.stdout)
            self.assertIn(message, result.stdout)
            self.assertEqual(original.read_bytes(), b"previous result")
            self.assertEqual(list(outputs.iterdir()), [original])

        check(0, "identical")
        saved = baseline.read_bytes()
        check(0, "same")
        driver.write_text('#!/bin/sh\necho changed > "$2"\n')
        check(1, "CHANGED")
        self.assertEqual(baseline.read_bytes(), saved)
        baseline.write_text("{}")
        check(1, "MISSING")
        self.assertEqual(baseline.read_text(), "{}")
        baseline.unlink()
        driver.write_text('#!/bin/sh\necho "$3" > "$2"\n')
        check(1, "DIFFER")
        self.assertFalse(baseline.exists())

    def test_resource_reports_and_disabled_measurements(self):
        self.capture("argv", "--cwd", ".", "--", "-o", "output.so")
        driver = self.root / "driver"
        driver.write_text('#!/bin/sh\necho image > "$2"\n')
        driver.chmod(0o755)
        report = self.root / "report.json"
        for runs in (0, 1):
            subprocess.run([
                sys.executable, HERE / "run.py", "specs", "--outdir", "output",
                "--linker", "qld=./driver", "--only", "qld", "--threads", "1",
                "--runs", "1", "--no-sync", "--strict", "--json", report,
                "--rusage-runs", str(runs),
            ], cwd=self.root, check=True, capture_output=True)
            row, = json.loads(report.read_text())
            for key in ("cpu", "sys", "rss_kib", "minflt", "majflt"):
                if runs:
                    self.assertGreaterEqual(row[key], 0)
                else:
                    self.assertIsNone(row[key])
            rendered = subprocess.check_output([
                sys.executable, HERE / "report.py", "--resources", report,
            ], text=True)
            self.assertIn("major faults", rendered)
            self.assertNotIn("nan", rendered.lower())
            for line in rendered.splitlines():
                if line.startswith("|"):
                    self.assertEqual(line.count("|"), 12, line)

    def test_relative_paths_and_strict_smoke_checks(self):
        self.capture("argv", "--cwd", ".", "--", "-o", "out")
        driver = self.root / "driver"
        driver.write_text('#!/bin/sh\necho image > "$2"\n')
        driver.chmod(0o755)
        cmd = [sys.executable, HERE / "run.py", "specs", "--outdir", "output", "--no-sync"]
        subprocess.run([*cmd, "--linker", "qld=./driver", "--only", "qld", "--threads", "1",
                        "--runs", "1", "--strict"], cwd=self.root, check=True, capture_output=True)
        result = subprocess.run([*cmd, "--determinism", "./driver", "--det-threads", "1,3"],
                                cwd=self.root, check=True, text=True, capture_output=True)
        self.assertIn("threads 1 / 3", result.stdout)
        self.assertIn("identical", result.stdout)
        driver.write_text('#!/bin/sh\n: > "$2"\n')
        result = subprocess.run([*cmd, "--linker", "qld=./driver", "--only", "qld",
                                 "--threads", "1", "--runs", "1", "--strict"],
                                cwd=self.root, text=True, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("BROKEN: smoke check failed", result.stdout)


if __name__ == "__main__":
    unittest.main()
