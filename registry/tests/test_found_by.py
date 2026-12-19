"""found_by: which target, harness and oracle found a defect (FINDING-TARGET-LINK-1).

Synthetic records only: no real finding, crasher path or upstream name appears here."""
import copy, os, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from helpers import TempRepo, write, HAVE_DATA, NEED_DATA
import fz
import fz_foundby

BASE = {"id": "KFZ-2026-900", "title": "synthetic title", "module": "example.test/lib", "scope": "upstream",
        "class": "c", "severity": "low", "disposition": "active", "security": False, "notes": "n",
        "dates": {"found": "2026-11-01"}, "repro": {"private_path": "registry/notes/x"},
        "_path": "/x/findings/KFZ-2026-900.json"}


def rec(**kw):
    r = copy.deepcopy(BASE)
    r.update(kw)
    return r


def check(*recs):
    return fz.check(list(recs))


class CheckWarnsAndValidates(unittest.TestCase):
    def test_active_record_without_found_by_warns_with_a_count(self):
        errs, warns = check(rec())
        self.assertEqual(errs, [])
        self.assertEqual([w for w in warns if "no found_by" in w][0][:2], "1 ")

    def test_count_covers_every_active_record_once(self):
        a = rec()
        b = rec(id="KFZ-2026-901", _path="/x/findings/KFZ-2026-901.json")
        c = rec(id="KFZ-2026-902", _path="/x/findings/KFZ-2026-902.json", disposition="withdrawn")
        warns = [w for w in check(a, b, c)[1] if "no found_by" in w]
        self.assertEqual(len(warns), 1)
        self.assertTrue(warns[0].startswith("2 active"))

    def test_record_with_found_by_does_not_warn(self):
        errs, warns = check(rec(found_by={"target_id": "pkg-x__FuzzX", "tool": "native-fuzz"}))
        self.assertEqual(errs, [])
        self.assertFalse([w for w in warns if "found_by" in w])

    def test_all_unknown_counts_as_present(self):
        fb = {k: "unknown" for k in fz_foundby.KEYS}
        errs, warns = check(rec(found_by=fb))
        self.assertEqual(errs, [])
        self.assertFalse([w for w in warns if "found_by" in w])

    def test_empty_object_is_valid(self):
        self.assertEqual(check(rec(found_by={}))[0], [])

    def test_wrong_type_is_an_error(self):
        for bad in ("native-fuzz", ["pkg__FuzzX"], 3, None):
            errs = check(rec(found_by=bad))[0]
            self.assertTrue(any("found_by must be an object" in e for e in errs), repr(bad))

    def test_wrong_value_type_is_an_error(self):
        for fb in ({"target_id": 7}, {"oracle": ["panic"]}, {"harness": ""}, {"campaign": None}):
            errs = check(rec(found_by=fb))[0]
            self.assertTrue(any("must be a non-empty string" in e for e in errs), repr(fb))

    def test_unknown_key_is_an_error(self):
        errs = check(rec(found_by={"target": "x"}))[0]
        self.assertTrue(any("unknown keys: target" in e for e in errs))

    def test_tool_vocabulary_is_closed_but_unknown_is_allowed(self):
        self.assertTrue(any("found_by.tool must be one of" in e for e in check(rec(found_by={"tool": "fuzzer"}))[0]))
        for t in fz_foundby.TOOLS + ("unknown",):
            self.assertEqual(check(rec(found_by={"tool": t}))[0], [], t)

    def test_malformed_found_by_fails_the_cli_check(self):
        t = TempRepo()
        try:
            r = rec(found_by="oops")
            r.pop("_path")
            import json
            write(os.path.join(t.reg, "findings", "KFZ-2026-900.json"), json.dumps(r))
            code, out = t.fz("check")
            self.assertEqual(code, 1, out)
            self.assertIn("found_by must be an object", out)
        finally:
            t.cleanup()


def slurp(path):
    with open(path) as f:
        return f.read()


def conf(text):
    f = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    f.write(text)
    f.close()
    return f.name


class Proposal(unittest.TestCase):
    def setUp(self):
        self.conf = conf("# c\nexample.test/svc/parser|FuzzParse|1h\nexample.test/svc/other|FuzzOther|1h\n"
                         "example.test/a|FuzzTwice|1h\nexample.test/b|FuzzTwice|1h\n")
        self.known = fz_foundby.load_targets([self.conf])

    def tearDown(self):
        os.unlink(self.conf)

    def rows(self, *recs):
        return fz_foundby.proposal_rows(list(recs), self.known)

    def test_repro_path_naming_a_fuzz_function_is_high_and_resolves(self):
        r = rec(repro={"private_path": "crashers/svc/example.test_svc_parser/FuzzParse/abc123"})
        (row,) = self.rows(r)
        self.assertEqual(row[0], "KFZ-2026-900")
        self.assertEqual(row[1], "example.test-svc-parser__FuzzParse")
        self.assertEqual(row[2], "native-fuzz")
        self.assertEqual(row[4], "high")
        self.assertIn("repro.private_path", row[3])

    def test_title_naming_a_fuzz_function_is_high(self):
        (row,) = self.rows(rec(title="FuzzOther: round trip loses a field"))
        self.assertEqual((row[1], row[4]), ("example.test-svc-other__FuzzOther", "high"))

    def test_record_without_evidence_is_unknown(self):
        (row,) = self.rows(rec())
        self.assertEqual((row[1], row[2], row[4]), ("unknown", "unknown", "none"))

    def test_crasher_dir_is_low_not_high(self):
        r = rec(crashers=["crashers/svc/FuzzParse/abc123"])
        (row,) = self.rows(r)
        self.assertEqual((row[1], row[4]), ("example.test-svc-parser__FuzzParse", "low"))

    def test_notes_are_used_only_when_nothing_stronger_names_one(self):
        both = rec(crashers=["crashers/svc/FuzzParse/abc"], notes="sibling FuzzOther is unaffected")
        self.assertEqual([x[1] for x in self.rows(both)], ["example.test-svc-parser__FuzzParse"])
        (row,) = self.rows(rec(notes="found by FuzzOther"))
        self.assertEqual((row[1], row[4]), ("example.test-svc-other__FuzzOther", "low"))

    def test_function_in_two_packages_is_not_guessed(self):
        (row,) = self.rows(rec(title="FuzzTwice panics"))
        self.assertEqual(row[1], "unknown__FuzzTwice")
        self.assertIn("2 targets.conf packages", row[3])

    def test_function_in_no_conf_gets_an_id_from_the_record_module_only(self):
        (row,) = self.rows(rec(title="FuzzNowhere panics"))
        self.assertEqual(row[1], "example.test-lib__FuzzNowhere")
        self.assertIn("no readable targets.conf", row[3])

    def test_tool_comes_from_source_or_quoted_text_never_a_guess(self):
        self.assertEqual(self.rows(rec(source="dast"))[0][2], "dast")
        self.assertEqual(self.rows(rec(source="review"))[0][2], "review")
        self.assertEqual(self.rows(rec(notes="caught by vdiff sweep"))[0][2], "crbx-fz vdiff")
        r = self.rows(rec(source="fuzz"))[0]
        self.assertEqual(r[2], "unknown")
        self.assertIn("source=fuzz does not say", r[3])

    def test_records_with_found_by_and_inactive_records_are_skipped(self):
        self.assertEqual(self.rows(rec(found_by={"tool": "manual"})), [])
        self.assertEqual(self.rows(rec(disposition="withdrawn")), [])

    def test_summary_counts_per_record_and_ranks_targets(self):
        recs = [rec(id="KFZ-2026-%d" % (900 + i), title="FuzzParse bug %d" % i) for i in range(3)]
        recs.append(rec(id="KFZ-2026-910", crashers=["crashers/svc/FuzzOther/x"]))
        recs.append(rec(id="KFZ-2026-911"))
        s = fz_foundby.summarize(self.rows(*recs))
        self.assertEqual((s["records"], s["high"], s["low"], s["none"]), (5, 3, 1, 1))
        self.assertEqual(s["distinct_high_targets"], 1)
        self.assertEqual(s["top_high"], [("example.test-svc-parser__FuzzParse", 3)])

    def test_tsv_has_five_columns_and_no_tabs_in_cells(self):
        text = fz_foundby.tsv(self.rows(rec(notes="a\tb\nFuzzOther")))
        for ln in text.splitlines():
            self.assertEqual(ln.count("\t"), 4, ln)

    def test_cli_writes_only_the_tsv_and_edits_no_record(self):
        t = TempRepo()
        try:
            import json
            r = rec(title="FuzzParse bug")
            r.pop("_path")
            p = os.path.join(t.reg, "findings", "KFZ-2026-900.json")
            write(p, json.dumps(r, indent=2) + "\n")
            before = slurp(p)
            out = os.path.join(t.root, "p.tsv")
            code, msg = t.fz("found-by-proposal", "--targets-conf", self.conf, "--out", out)
            self.assertEqual(code, 0, msg)
            self.assertEqual(slurp(p), before)
            self.assertIn("KFZ-2026-900\texample.test-svc-parser__FuzzParse\tnative-fuzz\t", slurp(out))
            self.assertIn("high 1, low 0, no evidence 0", msg)
        finally:
            t.cleanup()


@unittest.skipUnless(HAVE_DATA, NEED_DATA)
class RealRegistryStillPasses(unittest.TestCase):
    def test_check_has_no_errors_on_the_committed_records(self):
        errs, warns = fz.check(fz.load())
        self.assertEqual(errs, [])


if __name__ == "__main__":
    unittest.main()
