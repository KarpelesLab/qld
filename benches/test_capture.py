"""Offline checks for capture and replay. Run with python3 benches/test_capture.py."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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
