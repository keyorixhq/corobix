"""Intake tests. The Go fixture is synthetic and harmless: a Fuzz target that panics
when the input length is exactly 7. Nothing here models a real library defect."""
import json, os, shutil, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from helpers import TempRepo, write
import fz_intake

GO_MOD = "module tinyharness\n\ngo 1.21\n"
LIB = """package lib

// Parse panics for inputs of exactly seven bytes (synthetic, harmless).
func Parse(b []byte) int {
	if len(b) == 7 {
		panic("synthetic length-7 condition")
	}
	return len(b)
}
"""
FUZZ = """package tinyharness

import (
	"testing"

	"tinyharness/lib"
)

func FuzzTiny(f *testing.F) {
	f.Add([]byte("x"))
	f.Fuzz(func(t *testing.T, b []byte) { lib.Parse(b) })
}
"""
NAME1, NAME2, NAME3 = "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", "cccccccccccccccc"


def corpus_file(n):
    return "go test fuzz v1\n[]byte(\"" + "q" * n + "\")\n"


def crasher(repo, name, n, proj="proj"):
    d = os.path.join(repo.root, "crashers", proj, "tinyharness", "FuzzTiny", name)
    write(os.path.join(d, name), corpus_file(n))
    write(os.path.join(d, "meta.txt"), "host=test\nreplay=none\n--- failure (first log) ---\n")
    return "crashers/%s/tinyharness/FuzzTiny/%s" % (proj, name)


class IntakeIntegration(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo()
        h = os.path.join(self.repo.root, "harnesses", "tiny")
        write(os.path.join(h, "go.mod"), GO_MOD)
        write(os.path.join(h, "lib", "lib.go"), LIB)
        write(os.path.join(h, "tiny_test.go"), FUZZ)

    def tearDown(self):
        self.repo.cleanup()

    def test_end_to_end(self):
        c1 = crasher(self.repo, NAME1, 7)
        # dry-run is the default: nothing is written
        rc, out = self.repo.fz("intake", "--no-notify")
        self.assertEqual(rc, 0, out)
        self.assertIn("new 1", out)
        self.assertEqual(self.repo.records(), {})
        self.assertEqual(self.repo.index("crashers.json"), {})

        rc, out = self.repo.fz("intake", "--apply", "--no-notify")
        self.assertEqual(rc, 0, out)
        recs = self.repo.records()
        self.assertEqual(len(recs), 1)
        r = next(iter(recs.values()))
        self.assertIn("reproduced 3/3", out)
        self.assertEqual(r["disposition"], "active")
        self.assertEqual(r["class"], "panic-other")
        self.assertEqual(r["severity"], "unrated")
        self.assertEqual(r["scope"], "upstream")
        self.assertEqual(r["module"], "tinyharness/lib")
        self.assertEqual(r["dates"]["reproduced"], r["dates"]["found"])
        self.assertEqual(r["repro"]["private_path"], c1)
        self.assertEqual(r["crashers"], [c1])
        self.assertEqual(r["next"]["text"], "triage")
        self.assertEqual(len(r["signature"]), 12)
        self.assertEqual(self.repo.index("crashers.json"), {c1: r["id"]})
        self.assertEqual(self.repo.index("signatures.json"), {r["signature"]: r["id"]})
        self.assertNotIn("qqqq", json.dumps(r))   # no input content in the record
        self.assertEqual(self.repo.fz("check")[0], 0)

        # idempotent: a second run sees the crasher as known
        rc, out = self.repo.fz("intake", "--apply", "--no-notify")
        self.assertIn("known 1", out)
        self.assertIn("new 0", out)
        self.assertEqual(len(self.repo.records()), 1)

        # second crasher, same signature -> duplicate, appended to the same record
        c2 = crasher(self.repo, NAME2, 7)
        rc, out = self.repo.fz("intake", "--apply", "--no-notify")
        self.assertIn("duplicate 1", out)
        self.assertIn("new 0", out)
        recs = self.repo.records()
        self.assertEqual(len(recs), 1)
        r = next(iter(recs.values()))
        self.assertEqual(r["crashers"], [c1, c2])

    def test_flaky_record_has_no_reproduced_date(self):
        c = crasher(self.repo, NAME3, 3)   # length 3 does not fail: 0/3
        rc, out = self.repo.fz("intake", "--apply", "--no-notify")
        self.assertEqual(rc, 0, out)
        r = next(iter(self.repo.records().values()))
        self.assertTrue(r["class"].endswith("-flaky"))
        self.assertNotIn("reproduced", r["dates"])
        self.assertIn("flaky 1", out)
        self.assertEqual(r["crashers"], [c])

    def test_unmapped_when_no_harness(self):
        d = os.path.join(self.repo.root, "crashers", "proj", "FuzzNoSuchTarget", NAME1)
        write(os.path.join(d, NAME1), corpus_file(7))
        rc, out = self.repo.fz("intake", "--apply", "--no-notify")
        self.assertIn("unmapped 1", out)
        self.assertEqual(self.repo.records(), {})

    def test_ignored_project_is_untouched(self):
        write(os.path.join(self.repo.root, "crashers", "upstream-wave1", "FuzzTiny", NAME1, NAME1), corpus_file(7))
        rc, out = self.repo.fz("intake", "--apply", "--no-notify")
        self.assertIn("ignored 1", out)
        self.assertEqual(self.repo.records(), {})

    def test_attach_links_to_existing_record(self):
        self.repo.add_record({"id": "KFZ-2026-001", "title": "t", "module": "m", "scope": "upstream",
                              "class": "c", "severity": "unrated", "disposition": "active",
                              "dates": {"found": "2026-01-01"}})
        c = crasher(self.repo, NAME1, 7)
        rc, out = self.repo.fz("intake", "--apply", "--no-notify", "--attach", "KFZ-2026-001")
        self.assertIn("attached 1", out)
        recs = self.repo.records()
        self.assertEqual(list(recs), ["KFZ-2026-001"])
        self.assertEqual(recs["KFZ-2026-001"]["crashers"], [c])
        self.assertEqual(recs["KFZ-2026-001"]["dates"], {"found": "2026-01-01"})

    def test_mark_false_positive(self):
        d = os.path.join(self.repo.root, "crashers", "proj", "pkg", "FuzzStale", "20260101T000000Z")
        write(os.path.join(d, NAME1), corpus_file(1))
        rel = "crashers/proj/pkg/FuzzStale"
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel)
        self.assertEqual(rc, 2)   # reason required
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason", "harness noise", "--apply")
        self.assertEqual(rc, 0, out)
        r = next(iter(self.repo.records().values()))
        self.assertEqual(r["disposition"], "false-positive")
        self.assertIn("harness noise", r["notes"])
        # now known, so intake no longer reports it
        rc, out = self.repo.fz("intake", "--no-notify")
        self.assertIn("known 1", out)
        self.assertIn("new 0", out)
        self.assertEqual(self.repo.fz("check")[0], 0)


class DiscoverUnit(unittest.TestCase):
    def test_layouts(self):
        repo = TempRepo()
        try:
            root = os.path.join(repo.root, "crashers")
            write(os.path.join(root, "a", "pkg", "FuzzX", "0123456789abcdef", "0123456789abcdef"), "x")
            write(os.path.join(root, "a", "pkg", "FuzzX", "0123456789abcdef", "meta.txt"), "k=v\n")
            write(os.path.join(root, "a", "pkg", "FuzzX", "0123456789abcdef", "logs", "l.log"), "x")
            write(os.path.join(root, "b", "FuzzY", "named_case"), "x")
            write(os.path.join(root, "c", "pkg", "FuzzZ", "20260101T000000Z", "fedcba9876543210"), "x")
            ents, ign = fz_intake.discover(root)
            got = sorted((e["project"], e["fn"], e["name"], os.path.basename(e["input"])) for e in ents)
            self.assertEqual(got, [("a", "FuzzX", "0123456789abcdef", "0123456789abcdef"),
                                   ("b", "FuzzY", "named_case", "named_case"),
                                   ("c", "FuzzZ", "20260101T000000Z", "fedcba9876543210")])
            self.assertEqual(fz_intake.parse_meta(ents[0]["path"]), {"k": "v"})
        finally:
            repo.cleanup()


if __name__ == "__main__":
    unittest.main()
