"""Tests for fz.py disclosure-draft command and new optional fields (cwe, fix_direction, duplicate_check).

Byte-safety proof: a sentinel string is written to a file at the repro path; every test
asserts that sentinel never appears in any form of draft output, proving the tool reads only
the stored path string and never opens the repro file.
"""
import glob, json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fz
from helpers import REG, DATA, HAVE_DATA, NEED_DATA, TempRepo

# Content that would only appear in output if the tool accidentally read the crasher file.
_CRASHER_SENTINEL = "CRASHER_CONTENT_SENTINEL_XY9Z_MUST_NEVER_APPEAR"
_CRASHER_REPO_PATH = "crashers/test/FuzzFoo/abc123def456"


def _full_fixture():
    """Minimal record with all three new optional fields populated."""
    return {
        "id": "KFZ-2026-999",
        "title": "example/lib: Foo panics on crafted input",
        "module": "example.com/lib",
        "versions": "v1.0.0 through v1.1.0",
        "scope": "upstream",
        "class": "panic-dos",
        "cwe": "CWE-400: Uncontrolled Resource Consumption",
        "severity": "moderate",
        "disposition": "active",
        "dates": {"found": "2026-11-01", "reproduced": "2026-11-01"},
        "repro": {"private_path": _CRASHER_REPO_PATH},
        "reachability": {"keyorix": "yes", "dashdiag": "no", "note": "via internal/foo only"},
        "fix_direction": "add a size check before allocating the buffer",
        "duplicate_check": "searched upstream GitHub issues for panic nil 2026-11-01, no existing report found",
        "notes": "plain-language note about the bug",
    }


def _minimal_fixture():
    """Record with only required fields; new optional fields absent."""
    return {
        "id": "KFZ-2026-998",
        "title": "example/lib2: Bar segfaults on empty input",
        "module": "example.com/lib2",
        "scope": "upstream",
        "class": "panic-nil-deref",
        "severity": "low",
        "disposition": "active",
        "dates": {"found": "2026-11-02"},
        "repro": {"private_path": _CRASHER_REPO_PATH},
        "notes": "note about why no security impact",
        "security": False,
        "security_note": "no attacker-reachable path; local only",
    }


class DisclosureDraftTest(unittest.TestCase):
    def setUp(self):
        self.t = TempRepo()
        # Create a real file at the crasher path so the byte-safety test is meaningful.
        crasher_dir = os.path.join(self.t.root, _CRASHER_REPO_PATH)
        os.makedirs(crasher_dir, exist_ok=True)
        with open(os.path.join(crasher_dir, "000000"), "w") as f:
            f.write(f"go test fuzz v1\nstring(\"{_CRASHER_SENTINEL}\")\n")

    def tearDown(self):
        self.t.cleanup()

    def test_full_draft_contains_all_rule7_sections(self):
        """Draft with all fields populated covers every rule-7 required section."""
        self.t.add_record(_full_fixture())
        rc, out = self.t.fz("disclosure-draft", "KFZ-2026-999")
        self.assertEqual(rc, 0, out)
        self.assertIn("example.com/lib", out)              # module
        self.assertIn("example/lib: Foo panics", out)      # title / summary
        self.assertIn("CWE-400", out)                      # CWE class
        self.assertIn("v1.0.0 through v1.1.0", out)        # affected versions
        self.assertIn("moderate", out)                     # severity
        self.assertIn(_CRASHER_REPO_PATH, out)             # repro path present
        self.assertIn("internal/foo only", out)            # reachability note
        self.assertIn("no existing report found", out)     # duplicate check
        self.assertIn("size check", out)                   # fix direction
        # timing line must include days and a date
        self.assertIn("30", out)
        self.assertIn("2026", out)

    def test_minimal_draft_has_placeholders_not_errors(self):
        """Record missing optional fields produces placeholders, not a crash."""
        self.t.add_record(_minimal_fixture())
        rc, out = self.t.fz("disclosure-draft", "KFZ-2026-998")
        self.assertEqual(rc, 0, out)
        self.assertIn("example.com/lib2", out)
        # placeholders appear for missing optional fields
        self.assertIn("before sending", out)

    # --- BYTE-SAFETY PROOF ---

    def test_crasher_file_exists_with_sentinel(self):
        """Prerequisite: the sentinel file really exists so the safety tests are meaningful."""
        p = os.path.join(self.t.root, _CRASHER_REPO_PATH, "000000")
        self.assertTrue(os.path.exists(p))
        with open(p) as f:
            self.assertIn(_CRASHER_SENTINEL, f.read())

    def test_text_draft_never_contains_crasher_file_content(self):
        """Text draft must contain the repro PATH but NEVER the content of that file."""
        self.t.add_record(_full_fixture())
        rc, out = self.t.fz("disclosure-draft", "KFZ-2026-999")
        self.assertEqual(rc, 0, out)
        self.assertIn(_CRASHER_REPO_PATH, out)
        self.assertNotIn(_CRASHER_SENTINEL, out)

    def test_json_draft_never_contains_crasher_file_content(self):
        """JSON draft must include the path string but NEVER the crasher file content."""
        self.t.add_record(_full_fixture())
        rc, out = self.t.fz("disclosure-draft", "KFZ-2026-999", "--format", "json")
        self.assertEqual(rc, 0, out)
        obj = json.loads(out)
        self.assertIn(_CRASHER_REPO_PATH, obj["repro_path"])
        self.assertNotIn(_CRASHER_SENTINEL, json.dumps(obj))

    # --- FORMAT AND FLAGS ---

    def test_json_format_has_required_keys(self):
        """--format json output is valid JSON with all rule-7 keys present."""
        self.t.add_record(_full_fixture())
        rc, out = self.t.fz("disclosure-draft", "KFZ-2026-999", "--format", "json")
        self.assertEqual(rc, 0, out)
        obj = json.loads(out)
        for k in ("id", "title", "module", "cwe", "affected_versions", "fix_status",
                  "severity", "repro_path", "reachability", "duplicate_check",
                  "fix_direction", "disclosure_deadline", "draft_date"):
            self.assertIn(k, obj, f"missing key: {k}")
        self.assertEqual(obj["id"], "KFZ-2026-999")
        self.assertIn("CWE-400", obj["cwe"])

    def test_days_flag_changes_deadline(self):
        """--days N changes the disclosure deadline line."""
        self.t.add_record(_full_fixture())
        rc30, out30 = self.t.fz("disclosure-draft", "KFZ-2026-999", "--days", "30")
        rc60, out60 = self.t.fz("disclosure-draft", "KFZ-2026-999", "--days", "60")
        self.assertEqual(rc30, 0); self.assertEqual(rc60, 0)
        self.assertIn("30", out30)
        self.assertIn("60", out60)
        # deadlines must differ
        import datetime as dt
        d30 = (dt.date.today() + dt.timedelta(days=30)).isoformat()
        d60 = (dt.date.today() + dt.timedelta(days=60)).isoformat()
        self.assertIn(d30, out30)
        self.assertIn(d60, out60)

    def test_unknown_id_exits_nonzero(self):
        """disclosure-draft on a nonexistent ID exits with a non-zero return code."""
        rc, out = self.t.fz("disclosure-draft", "KFZ-2026-000")
        self.assertNotEqual(rc, 0)

    # --- IDENTIFIERS AND LINKS (rule 9) ---

    def test_subject_has_no_internal_id_and_ref_is_last_line(self):
        """The maintainer-facing subject carries no KFZ id; the id appears only as a Ref: line."""
        self.t.add_record(_full_fixture())
        rc, out = self.t.fz("disclosure-draft", "KFZ-2026-999")
        self.assertEqual(rc, 0, out)
        subj = [l for l in out.splitlines() if l.startswith("Subject:")]
        self.assertEqual(len(subj), 1)
        self.assertNotIn("KFZ", subj[0])
        self.assertIn("Ref: KFZ-2026-999", out)

    def test_json_draft_has_ref(self):
        self.t.add_record(_full_fixture())
        rc, out = self.t.fz("disclosure-draft", "KFZ-2026-999", "--format", "json")
        self.assertEqual(json.loads(out)["ref"], "KFZ-2026-999")

    def test_links_valid_passes_check(self):
        rec = dict(_full_fixture(), links=[{"type": "pr", "url": "https://github.com/o/r/pull/7"}])
        self.t.add_record(rec)
        rc, out = self.t.fz("check")
        self.assertEqual(rc, 0, out)

    def test_links_bad_type_and_bare_url_rejected(self):
        for bad in ([{"type": "ticket", "url": "https://x.example/1"}],
                    [{"type": "pr", "url": "#12"}],
                    [{"type": "pr", "url": "http://x.example/1"}],
                    "not a list"):
            t = TempRepo()
            try:
                t.add_record(dict(_full_fixture(), links=bad))
                rc, out = t.fz("check")
                self.assertNotEqual(rc, 0, f"{bad!r}: {out}")
            finally:
                t.cleanup()

    def test_bare_ref_warns_only_for_new_records(self):
        old = dict(_full_fixture(), notes="see keyorix#5212")
        self.t.add_record(old)
        rc, out = self.t.fz("check")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("bare #N", out)
        t = TempRepo()
        try:
            rec = dict(_full_fixture(), notes="see keyorix#5212")
            rec["dates"] = {"found": "2026-12-08"}
            t.add_record(rec)
            rc, out = t.fz("check")
            self.assertEqual(rc, 0, out)
            self.assertIn("bare #N", out)
        finally:
            t.cleanup()

    # --- SCHEMA CHECK ---

    def test_check_accepts_new_optional_fields(self):
        """check() accepts records with cwe/fix_direction/duplicate_check."""
        self.t.add_record(_full_fixture())
        rc, out = self.t.fz("check")
        self.assertEqual(rc, 0, out)

    def test_check_rejects_non_string_cwe(self):
        """check() errors when cwe is not a string."""
        rec = dict(_full_fixture(), cwe=400)
        self.t.add_record(rec)
        rc, out = self.t.fz("check")
        self.assertNotEqual(rc, 0)
        self.assertIn("cwe must be a string", out)

    def test_check_rejects_non_string_fix_direction(self):
        """check() errors when fix_direction is not a string."""
        rec = dict(_full_fixture(), fix_direction=True)
        self.t.add_record(rec)
        rc, out = self.t.fz("check")
        self.assertNotEqual(rc, 0)
        self.assertIn("fix_direction must be a string", out)

    def test_check_rejects_non_string_duplicate_check(self):
        """check() errors when duplicate_check is not a string."""
        rec = dict(_full_fixture(), duplicate_check=["none"])
        self.t.add_record(rec)
        rc, out = self.t.fz("check")
        self.assertNotEqual(rc, 0)
        self.assertIn("duplicate_check must be a string", out)

    @unittest.skipUnless(HAVE_DATA, NEED_DATA)
    def test_new_fields_optional_on_real_records(self):
        """check() on the real committed records still passes when new fields are stripped."""
        recs = []
        for p in sorted(glob.glob(os.path.join(DATA, "findings", "KFZ-*.json"))):
            with open(p) as f:
                r = json.load(f)
            r.pop("cwe", None)
            r.pop("fix_direction", None)
            r.pop("duplicate_check", None)
            r["_path"] = p
            recs.append(r)
        self.assertGreater(len(recs), 0)
        e, _ = fz.check(recs)
        self.assertEqual(e, [])

    @unittest.skipUnless(HAVE_DATA, NEED_DATA)
    def test_real_records_with_new_fields_still_pass_check(self):
        """check() on the real committed records (including newly added fields) passes."""
        recs = []
        for p in sorted(glob.glob(os.path.join(DATA, "findings", "KFZ-*.json"))):
            with open(p) as f:
                r = json.load(f)
            r["_path"] = p
            recs.append(r)
        self.assertGreater(len(recs), 0)
        e, _ = fz.check(recs)
        self.assertEqual(e, [])


if __name__ == "__main__":
    unittest.main()
