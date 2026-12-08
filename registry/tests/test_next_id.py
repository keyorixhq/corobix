"""Id allocation must skip ids claimed by open PRs (three parallel sessions all took KFZ-2026-215)."""
import json, os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from helpers import TempRepo
import fz


def pr(*paths):
    return {"files": [{"path": p} for p in paths]}


class OpenPrIds(unittest.TestCase):
    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in ("FZ_OPEN_PRS_JSON", "FZ_NO_OPEN_PRS")}
        os.environ.pop("FZ_NO_OPEN_PRS", None)

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_reads_only_record_files_of_the_year(self):
        os.environ["FZ_OPEN_PRS_JSON"] = json.dumps([
            pr("registry/findings/KFZ-2026-215.json", "registry/VIEW.md"),
            pr("registry/findings/KFZ-2026-217.json", "registry/findings/KFZ-2025-300.json"),
            pr("crashers/x/KFZ-2026-999.json"),
            {"files": None}])
        self.assertEqual(fz.open_pr_ids(2026), {215, 217})   # explicit year: independent of today

    def test_new_record_skips_ids_in_open_prs(self):
        yr = fz.today().year
        os.environ["FZ_OPEN_PRS_JSON"] = json.dumps([pr("registry/findings/KFZ-%d-216.json" % yr)])
        recs = [{"id": "KFZ-%d-214" % yr}, {"id": "KFZ-%d-215" % yr}]
        self.assertEqual(fz.new_record(recs, "m", "t", "c")["id"], "KFZ-%d-217" % yr)

    def test_without_open_prs_behaviour_is_unchanged(self):
        os.environ["FZ_NO_OPEN_PRS"] = "1"
        recs = [{"id": "KFZ-%d-005" % fz.today().year}]
        self.assertEqual(fz.new_record(recs, "m", "t", "c")["id"], "KFZ-%d-006" % fz.today().year)

    def test_unreadable_list_warns_and_does_not_block(self):
        os.environ["FZ_OPEN_PRS_JSON"] = "not json"
        self.assertEqual(fz.open_pr_ids(2026), set())


class CliUsesIt(unittest.TestCase):
    def test_new_command_allocates_above_open_pr_ids(self):
        t = TempRepo()
        try:
            yr = fz.today().year
            t.add_record({"id": "KFZ-%d-001" % yr, "title": "t", "module": "m", "scope": "upstream", "class": "c",
                          "severity": "unrated", "disposition": "active", "dates": {"found": "2026-01-01"}})
            rc, out = t.fz("new", "--module", "example.com/m", "--title", "x", "--class", "c",
                           FZ_NO_OPEN_PRS="", FZ_OPEN_PRS_JSON=json.dumps([pr("registry/findings/KFZ-%d-002.json" % yr)]))
            self.assertEqual(rc, 0, out)
            self.assertIn("KFZ-%d-003" % yr, out)
        finally:
            t.cleanup()


if __name__ == "__main__":
    unittest.main()
