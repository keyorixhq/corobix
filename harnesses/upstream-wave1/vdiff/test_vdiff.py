#!/usr/bin/env python3
"""Offline tests for vdiff.py (no network, no Go): classification and profile parsing.

  python3 -m unittest harnesses/upstream-wave1/vdiff/test_vdiff.py
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vdiff  # noqa: E402


class Classify(unittest.TestCase):
    def test_equal(self):
        self.assertIsNone(vdiff.classify(("accept", "aa"), ("accept", "aa")))

    def test_output_change_only(self):
        self.assertEqual(vdiff.classify(("accept", "aa"), ("accept", "bb"))[0], "behaviour-change")

    def test_accept_reject_change(self):
        cls, det = vdiff.classify(("accept", "aa"), ("reject", "-"))
        self.assertEqual(cls, "behaviour-change")
        self.assertIn("accept->reject", det)

    def test_fixed(self):
        self.assertEqual(vdiff.classify(("panic", "x"), ("reject", "-"))[0], "fixed-in-latest")
        self.assertEqual(vdiff.classify(("timeout", ""), ("accept", "x"))[0], "fixed-in-latest")

    def test_regression(self):
        self.assertEqual(vdiff.classify(("accept", "x"), ("panic", "y"))[0], "regression-in-latest")
        self.assertEqual(vdiff.classify(("accept", "x"), ("fatal", "-"))[0], "regression-in-latest")

    def test_components(self):
        # one parser fixed, another changed verdict: fixed wins over behaviour-change, regression wins over both
        p = ("a=panic,b=ok,c=ok", "h1")
        l = ("a=ok,b=err,c=ok", "h2")
        self.assertEqual(vdiff.classify(p, l)[0], "fixed-in-latest")
        l2 = ("a=ok,b=panic,c=ok", "h2")
        self.assertEqual(vdiff.classify(p, l2)[0], "regression-in-latest")

    def test_same_verdicts_different_output(self):
        cls, det = vdiff.classify(("a=ok,b=ok", "h1"), ("a=ok,b=ok", "h2"))
        self.assertEqual(cls, "behaviour-change")
        self.assertIn("different output", det)


class Profile(unittest.TestCase):
    def test_parse_profile_keeps_hit_blocks_only(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "p.out"
            p.write_text("mode: set\n"
                         "example.com/m/a.go:10.2,12.3 2 1\n"
                         "example.com/m/a.go:20.2,22.3 2 0\n"
                         "example.com/m/sub/b.go:5.1,9.9 4 3\n")
            self.assertEqual(vdiff.parse_profile(p), [("example.com/m/a.go", 10, 12), ("example.com/m/sub/b.go", 5, 9)])


class Digest(unittest.TestCase):
    def test_read_digest(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "d.tsv"
            p.write_text("abc\tFuzzX\taccept\th1\nbroken line\n")
            self.assertEqual(vdiff.read_digest(p), {("abc", "FuzzX"): ("accept", "h1")})


if __name__ == "__main__":
    unittest.main()
