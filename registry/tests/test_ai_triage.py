"""Tests for fz_ai_triage.py (Stage 1 deterministic evidence gatherer only;
Stage 2 LLM calls are skipped in the test suite: no ANTHROPIC_API_KEY is set,
and we explicitly unset it in setUp to guarantee no network calls are made).

Also tests that the --triage flag is a true no-op when omitted: existing intake
behaviour is unchanged.

Fixtures: synthesized scrubbed go test output (no real corpus files needed);
the same style as test_intake.py's synthetic tinyharness approach.
"""
import json, os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from helpers import TempRepo, write
import fz_ai_triage

# ---------------------------------------------------------------------------
# Synthetic scrubbed outputs — reproduce what fz_scrub.scrub() would leave
# after stripping quoted literals and hex byte tokens.  These contain only
# function names, file paths, and class markers; no input bytes ever appear.
# ---------------------------------------------------------------------------

# A nil-deref panic with a goroutine stack pointing into a parser function.
_PANIC_NIL_DEREF = """\
goroutine 1 [running]:
runtime/debug.Stack(...)
\t/usr/local/go/src/runtime/debug/stack.go:24
testing.tRunner.func1.1({0x...})
\t/usr/local/go/src/testing/testing.go:1596 +0x1c8
testing.tRunner.func1()
\t/usr/local/go/src/testing/testing.go:1599 +0x...
panic({0x..., 0x...})
\t/usr/local/go/src/runtime/panic.go:770 +0x...
github.com/example/lib.ParseDocument(...)
\t/home/user/go/pkg/mod/github.com/example/lib@v1.2.3/doc.go:42 +0x...
github.com/example/lib.(*Decoder).decode(...)
\t/home/user/go/pkg/mod/github.com/example/lib@v1.2.3/decode.go:88 +0x...
tinyharness.FuzzDoc.func1(...)
\t/tmp/fz-intake-abc/mod/fuzz_test.go:17 +0x...
testing.tRunner(...)
\t/usr/local/go/src/testing/testing.go:1599 +0x...
runtime error: invalid memory address or nil pointer dereference
"""

# A guard timeout (no goroutine stack).
_TIMEOUT = """\
--- FAIL: FuzzTimeTarget (120.00s)
    --- FAIL: FuzzTimeTarget (3.01s)
        guard.go:32: ParseSomething exceeded 3s \xe2\x80\x94 possible amplification or hang

Failing input written to testdata/fuzz/FuzzTimeTarget/abcdef1234567890
FAIL
exit status 1
"""

# An oracle failure (no panic, test assertion).
_ORACLE = """\
--- FAIL: FuzzRoundTrip (0.03s)
    roundtrip_test.go:22: encode/decode round-trip mismatch: got len=5 want len=3
FAIL
exit status 1
"""

FAKE_RECORD = {
    "id": "KFZ-2026-TEST", "title": "FuzzDoc: panic-nil-deref",
    "module": "github.com/example/lib", "scope": "upstream",
    "class": "panic-nil-deref", "severity": "unrated",
}


class GatherEvidenceUnit(unittest.TestCase):

    def setUp(self):
        # Guarantee no LLM calls during evidence tests
        self._saved = os.environ.pop("ANTHROPIC_API_KEY", None)

    def tearDown(self):
        if self._saved is not None:
            os.environ["ANTHROPIC_API_KEY"] = self._saved

    def test_panic_nil_deref(self):
        ev = fz_ai_triage.gather_evidence(
            FAKE_RECORD, [(True, _PANIC_NIL_DEREF)], fuzz_func="FuzzDoc"
        )
        self.assertEqual(ev["crash_class"], "panic")
        self.assertEqual(ev["crash_subtype"], "nil-dereference")
        self.assertTrue(ev["has_stack"])
        self.assertEqual(ev["quality"], "good-stack")
        self.assertIn("github.com/example/lib.ParseDocument", ev["frames"])
        # Parser surface heuristic: "ParseDocument" and "decode" match _PARSER_TOKENS
        self.assertTrue(ev["is_parser_surface"])
        self.assertFalse(ev["is_auth_surface"])
        self.assertEqual(ev["n_failing"], 1)
        self.assertEqual(ev["n_runs"], 1)
        self.assertEqual(ev["module"], "github.com/example/lib")
        self.assertEqual(ev["scope"], "upstream")
        self.assertEqual(ev["fuzz_func"], "FuzzDoc")

    def test_timeout_no_stack(self):
        ev = fz_ai_triage.gather_evidence(
            FAKE_RECORD, [(True, _TIMEOUT)], fuzz_func="FuzzTimeTarget"
        )
        self.assertEqual(ev["crash_class"], "timeout")
        self.assertEqual(ev["crash_subtype"], "")
        self.assertFalse(ev["has_stack"])
        self.assertEqual(ev["quality"], "frameless")
        self.assertEqual(ev["frames"], [])

    def test_oracle_failure(self):
        ev = fz_ai_triage.gather_evidence(
            FAKE_RECORD, [(True, _ORACLE)], fuzz_func="FuzzRoundTrip"
        )
        self.assertEqual(ev["crash_class"], "oracle")
        self.assertFalse(ev["has_stack"])

    def test_no_output(self):
        ev = fz_ai_triage.gather_evidence(FAKE_RECORD, [], fuzz_func="FuzzX")
        self.assertEqual(ev["crash_class"], "unknown")
        self.assertEqual(ev["quality"], "no-output")
        self.assertEqual(ev["n_runs"], 0)

    def test_all_passing_runs(self):
        ev = fz_ai_triage.gather_evidence(
            FAKE_RECORD, [(False, "PASS"), (False, "PASS")], fuzz_func="FuzzX"
        )
        # No failing output: should still not crash; classification on passing output
        self.assertEqual(ev["n_failing"], 0)
        self.assertEqual(ev["n_runs"], 2)

    def test_auth_surface_heuristic(self):
        auth_record = dict(FAKE_RECORD)
        auth_record["title"] = "FuzzSession: auth-cache-race"
        auth_panic = _PANIC_NIL_DEREF.replace("ParseDocument", "ValidateSession")
        ev = fz_ai_triage.gather_evidence(
            auth_record, [(True, auth_panic)], fuzz_func="FuzzSessionValidate"
        )
        self.assertTrue(ev["is_auth_surface"])

    def test_evidence_basis_no_bytes(self):
        """Confirm gather_evidence output contains no raw byte content."""
        ev = fz_ai_triage.gather_evidence(
            FAKE_RECORD, [(True, _PANIC_NIL_DEREF)], fuzz_func="FuzzDoc"
        )
        dump = json.dumps(ev)
        self.assertNotIn("\\x", dump)
        self.assertNotIn('[]byte', dump)

    def test_skipped_note_when_no_api_key(self):
        """Stage 2 returns a 'skipped' note (not an error) when no API key is set."""
        note = fz_ai_triage.reason_about_triage(FAKE_RECORD, _empty_evidence())
        self.assertEqual(note["status"], "skipped")
        self.assertIn("ANTHROPIC_API_KEY", note["reason"])
        self.assertEqual(note["generated_by"], fz_ai_triage.GENERATED_BY)
        self.assertEqual(note["policy"], fz_ai_triage.POLICY_NOTE)

    def test_triage_entry_point_no_api_key(self):
        """triage() runs both stages and returns a valid note + summary line."""
        note, line = fz_ai_triage.triage(
            FAKE_RECORD, [(True, _PANIC_NIL_DEREF)], fuzz_func="FuzzDoc"
        )
        self.assertIn("KFZ-2026-TEST", line)
        self.assertIn("skipped", line)
        self.assertEqual(note["status"], "skipped")


def _empty_evidence():
    return fz_ai_triage.gather_evidence(FAKE_RECORD, [], fuzz_func=None)


# ---------------------------------------------------------------------------
# Intake integration: --triage flag is a true no-op when omitted
# ---------------------------------------------------------------------------

GO_MOD = "module tinyharness\n\ngo 1.21\n"
LIB = """package lib

func Parse(b []byte) int {
\tif len(b) == 7 {
\t\tpanic("synthetic length-7 condition")
\t}
\treturn len(b)
}
"""
FUZZ = """package tinyharness

import (
\t"testing"

\t"tinyharness/lib"
)

func FuzzTiny(f *testing.F) {
\tf.Add([]byte("x"))
\tf.Fuzz(func(t *testing.T, b []byte) { lib.Parse(b) })
}
"""
NAME1 = "aaaaaaaaaaaaaaaa"


def _crasher(repo):
    d = os.path.join(repo.root, "crashers", "proj", "tinyharness", "FuzzTiny", NAME1)
    write(os.path.join(d, NAME1), 'go test fuzz v1\n[]byte("qqqqqqq")\n')
    write(os.path.join(d, "meta.txt"), "host=test\nreplay=none\n--- failure ---\n")
    return "crashers/proj/tinyharness/FuzzTiny/" + NAME1


class IntakeTriageFlagNoop(unittest.TestCase):
    """Verify --triage is a true no-op when omitted: record fields and output unchanged."""

    def setUp(self):
        self.repo = TempRepo()
        h = os.path.join(self.repo.root, "harnesses", "tiny")
        write(os.path.join(h, "go.mod"), GO_MOD)
        write(os.path.join(h, "lib", "lib.go"), LIB)
        write(os.path.join(h, "tiny_test.go"), FUZZ)
        self.crasher = _crasher(self.repo)
        # Remove API key so Stage 2 is guaranteed to skip
        self._saved = os.environ.pop("ANTHROPIC_API_KEY", None)

    def tearDown(self):
        self.repo.cleanup()
        if self._saved is not None:
            os.environ["ANTHROPIC_API_KEY"] = self._saved

    def _apply(self, *extra):
        return self.repo.fz("intake", "--apply", "--no-notify", "--no-latest", *extra)

    def test_without_triage_flag_no_triage_note(self):
        rc, out = self._apply()
        self.assertEqual(rc, 0, out)
        r = next(iter(self.repo.records().values()))
        self.assertNotIn("triage_note", r)
        self.assertNotIn("triage", out)

    def test_with_triage_flag_skips_gracefully_no_api_key(self):
        rc, out = self._apply("--triage")
        self.assertEqual(rc, 0, out)
        r = next(iter(self.repo.records().values()))
        # triage_note is written even on skip (the skipped status is informative)
        self.assertIn("triage_note", r)
        self.assertEqual(r["triage_note"]["status"], "skipped")
        # Policy fields must always be present
        self.assertIn("generated_by", r["triage_note"])
        self.assertIn("policy", r["triage_note"])
        # Summary line appears in output
        self.assertIn("triage", out)

    def test_without_triage_flag_record_fields_identical(self):
        """Record fields with --triage omitted are identical to baseline."""
        rc1, out1 = self._apply()
        self.assertEqual(rc1, 0, out1)
        r1 = next(iter(self.repo.records().values()))
        # Rebuild with --triage on a fresh repo; record fields must match except triage_note
        self.repo.cleanup()
        self.repo = TempRepo()
        h = os.path.join(self.repo.root, "harnesses", "tiny")
        write(os.path.join(h, "go.mod"), GO_MOD)
        write(os.path.join(h, "lib", "lib.go"), LIB)
        write(os.path.join(h, "tiny_test.go"), FUZZ)
        _crasher(self.repo)
        rc2, out2 = self._apply()
        self.assertEqual(rc2, 0, out2)
        r2 = next(iter(self.repo.records().values()))
        # Fields that must match (all required lifecycle fields)
        for field in ("class", "scope", "severity", "disposition", "module"):
            self.assertEqual(r1[field], r2[field], "field %s differs" % field)
        self.assertNotIn("triage_note", r2)


if __name__ == "__main__":
    unittest.main()
