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

    def test_first_party_harness_found_in_project_checkout(self):
        fp = os.path.join(self.repo.root, "elsewhere", "fpmod")   # outside harnesses/
        write(os.path.join(fp, "go.mod"), GO_MOD)
        write(os.path.join(fp, "lib", "lib.go"), LIB)
        write(os.path.join(fp, "fp_test.go"), FUZZ.replace("FuzzTiny", "FuzzFirstParty"))
        d = os.path.join(self.repo.root, "crashers", "fpproj", "pkg", "FuzzFirstParty", NAME1)
        write(os.path.join(d, NAME1), corpus_file(7))
        rc, out = self.repo.fz("intake", "--no-notify")
        self.assertIn("unmapped 1", out)   # nothing maps the project yet
        rc, out = self.repo.fz("intake", "--no-notify", FZ_FIRST_PARTY_DIRS="fpproj=" + fp)
        self.assertIn("new 1", out)
        self.assertIn("unmapped 0", out)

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


class MarkHandled(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo()
        self.a1 = self.mk("FuzzA", "20260101T000000Z")
        self.a2 = self.mk("FuzzA", "20260102T000000Z")
        self.b1 = self.mk("FuzzB", NAME1)

    def tearDown(self):
        self.repo.cleanup()

    def mk(self, fn, name):
        d = os.path.join(self.repo.root, "crashers", "keyorix", "pkg", fn, name)
        write(os.path.join(d, NAME2), corpus_file(1))
        return "crashers/keyorix/pkg/%s/%s" % (fn, name)

    def test_requires_reason_and_ref(self):
        self.assertEqual(self.repo.fz("intake", "--mark-handled", "crashers/keyorix", "--ref", "PR #1")[0], 2)
        self.assertEqual(self.repo.fz("intake", "--mark-handled", "crashers/keyorix", "--reason", "x")[0], 2)
        self.assertEqual(self.repo.fz("intake", "--mark-handled", "crashers/nope", "--ref", "r", "--reason", "x")[0], 2)

    def test_dry_run_then_apply_one_record_per_function(self):
        args = ("intake", "--mark-handled", "crashers/keyorix/pkg/*", "--ref", "ledger row 60, PR #1949",
                "--reason", "fixed first-party", "--no-notify")
        rc, out = self.repo.fz(*args)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.repo.records(), {})   # dry-run writes nothing
        rc, out = self.repo.fz(*args, "--apply")
        self.assertEqual(rc, 0, out)
        recs = self.repo.records()
        self.assertEqual(len(recs), 2)
        by_fn = {r["title"].split(":")[0]: r for r in recs.values()}
        self.assertEqual(by_fn["FuzzA"]["crashers"], [self.a1, self.a2])
        self.assertEqual(by_fn["FuzzB"]["crashers"], [self.b1])
        for r in recs.values():
            self.assertEqual(r["disposition"], "handled-elsewhere")
            self.assertEqual(r["ref"], "ledger row 60, PR #1949")
        self.assertEqual(self.repo.fz("check")[0], 0)
        # repeated intake lists them as handled, not unmapped or new
        rc, out = self.repo.fz("intake", "--no-notify")
        self.assertIn("handled 3", out)
        self.assertIn("unmapped 0", out)
        # re-marking is a no-op
        rc, out = self.repo.fz(*args, "--apply")
        self.assertIn("nothing to do", out)
        self.assertEqual(len(self.repo.records()), 2)
        # counted nowhere
        rc, out = self.repo.fz("counters")
        self.assertIn("found 0", out)
        self.assertIn("Not counted: 2", out)

    def test_check_rejects_missing_ref(self):
        self.repo.add_record({"id": "KFZ-2026-001", "title": "t", "module": "m", "scope": "first-party",
                              "class": "c", "severity": "unrated", "disposition": "handled-elsewhere",
                              "dates": {"found": "2026-01-01"}, "notes": "n"})
        rc, out = self.repo.fz("check")
        self.assertEqual(rc, 1)
        self.assertIn("requires a ref", out)

    def test_attach_links_without_replay(self):
        self.repo.add_record({"id": "KFZ-2026-001", "title": "t", "module": "m", "scope": "upstream",
                              "class": "c", "severity": "unrated", "disposition": "active",
                              "dates": {"found": "2026-01-01"}})
        rc, out = self.repo.fz("intake", "--mark-handled", "crashers/keyorix/pkg/FuzzB", "--attach",
                               "KFZ-2026-001", "--reason", "not replayed, same defect", "--apply")
        self.assertEqual(rc, 0, out)
        r = self.repo.records()["KFZ-2026-001"]
        self.assertEqual(r["disposition"], "active")
        self.assertEqual(r["crashers"], [self.b1])
        self.assertIn("not replayed", r["notes"])
        self.assertEqual(self.repo.index("crashers.json"), {self.b1: "KFZ-2026-001"})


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


class HarnessesDirOverride(unittest.TestCase):
    """The harness trees are tool code and can live outside the data repo (FZ_HARNESSES)."""

    def test_default_and_override(self):
        import fz_intake
        old = os.environ.pop("FZ_HARNESSES", None)
        try:
            self.assertEqual(fz_intake.harnesses_dir("/data"), "/data/harnesses")
            os.environ["FZ_HARNESSES"] = "/tools/harnesses"
            self.assertEqual(fz_intake.harnesses_dir("/data"), "/tools/harnesses")
            # records keep the repo-relative spelling wherever the trees live
            self.assertEqual(fz_intake.relpath("/data", "/tools/harnesses/libs/x_test.go"), "harnesses/libs/x_test.go")
            self.assertEqual(fz_intake.relpath("/data", "/data/crashers/a"), "crashers/a")
        finally:
            os.environ.pop("FZ_HARNESSES", None)
            if old is not None:
                os.environ["FZ_HARNESSES"] = old


def _engine_rec(**kw):
    r = {"schema": "crbx-fz.finding/v1", "title": "p.Parse crashes with an out-of-range index or slice bound",
         "module": "example.com/m", "class": "panic-index", "severity": "unrated",
         "signature": "2f04a8de6151ca8706e01448e7a4ab3a",
         "source": {"tool": "crbx-fz", "version": "0.1.0-dev", "target": "p.Parse"},
         "triage": {"label": "DEFECT", "rule": "a rule", "confidence": "high"},
         "location": {"file": "p/p.go", "line": 6}, "commit": "abc",
         "evidence": "runtime error: index out of range [5] with length 4",
         "repro": {"command": "crbx-fz quick --target 'p.Parse' .", "input_kept": False},
         "dates": {"found": "2026-12-07"}}
    r.update(kw)
    return r


class FindingIntake(unittest.TestCase):
    """fz.py intake --finding: files crbx-fz records, refuses bad ones, dedupes by engine signature."""

    def setUp(self):
        self.t = TempRepo()
        self.d = os.path.join(self.t.root, "in")
        os.makedirs(self.d)

    def tearDown(self):
        self.t.cleanup()

    def put(self, name, rec):
        write(os.path.join(self.d, name), json.dumps(rec))

    def test_dry_run_writes_nothing_then_apply_files_one_record(self):
        self.put("a.json", _engine_rec())
        rc, out = self.t.fz("intake", "--finding", self.d, "--scope", "first-party")
        self.assertEqual(rc, 0, out)
        self.assertIn("1 new", out)
        self.assertEqual(self.t.records(), {})
        rc, out = self.t.fz("intake", "--finding", self.d, "--scope", "first-party", "--apply")
        self.assertEqual(rc, 0, out)
        recs = self.t.records()
        self.assertEqual(len(recs), 1)
        r = next(iter(recs.values()))
        self.assertEqual((r["scope"], r["severity"], r["disposition"], r["source"]), ("first-party", "unrated", "active", "fuzz"))
        self.assertEqual(r["signature"], "2f04a8de6151")
        self.assertEqual(r["crbxfz"]["signature"], "2f04a8de6151ca8706e01448e7a4ab3a")
        self.assertEqual(r["crbxfz"]["verdict"]["label"], "DEFECT")
        self.assertNotIn("triage", r)  # that key is the AI-T1 format
        rc, out = self.t.fz("check")
        self.assertEqual(rc, 0, out)  # a filed record passes the registry's own check

    def test_library_version_is_kept_and_checked(self):
        # DUALV1: the version of the fuzzed library travels in the record
        self.put("a.json", _engine_rec(library_version="v1.4.2"))
        rc, out = self.t.fz("intake", "--finding", self.d, "--scope", "upstream", "--apply")
        self.assertEqual(rc, 0, out)
        r = next(iter(self.t.records().values()))
        self.assertEqual(r["crbxfz"]["library_version"], "v1.4.2")
        self.assertEqual(r["versions"], "v1.4.2")
        rc, out = self.t.fz("check")
        self.assertEqual(rc, 0, out)
        # a record without it is filed as before, and a malformed value is refused
        self.put("a.json", _engine_rec(signature="3f04a8de6151ca8706e01448e7a4ab3a", library_version="../x y"))
        rc, out = self.t.fz("intake", "--finding", self.d, "--scope", "upstream", "--apply")
        self.assertEqual(rc, 2, out)
        self.assertIn("library_version", out)
        self.assertEqual(len(self.t.records()), 1)

    def test_same_signature_is_known_not_new(self):
        self.put("a.json", _engine_rec())
        self.t.fz("intake", "--finding", self.d, "--scope", "first-party", "--apply")
        rc, out = self.t.fz("intake", "--finding", self.d, "--scope", "first-party", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertIn("known", out)
        self.assertEqual(len(self.t.records()), 1)

    def test_refuses_stored_input_unknown_schema_and_evidence_on_other_classes(self):
        bad = {
            "kept.json": _engine_rec(repro={"command": "x", "input_kept": True}),
            "schema.json": _engine_rec(schema="other/v9"),
            "ev.json": _engine_rec(**{"class": "oracle-mismatch"}),
            "abs.json": _engine_rec(location={"file": "/etc/passwd", "line": 1}),
            "sev.json": _engine_rec(severity="high"),
        }
        for n, r in bad.items():
            self.put(n, r)
        rc, out = self.t.fz("intake", "--finding", self.d, "--scope", "upstream", "--apply")
        self.assertEqual(rc, 2, out)
        self.assertEqual(out.count("REFUSED"), 5, out)
        self.assertEqual(self.t.records(), {})

    def test_scope_is_required(self):
        self.put("a.json", _engine_rec())
        rc, out = self.t.fz("intake", "--finding", self.d)
        self.assertEqual(rc, 2, out)
        self.assertIn("--scope", out)
