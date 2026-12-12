import datetime as dt, os, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_pipecov as P

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
# Functions with open entries. Alphabetical order is what made the old job blind: the first 40 inputs
# alphabetically were always the same ones, and the pgx / MySQL / Mongo functions sort after them.
EARLY = ["FuzzA%02d" % i for i in range(1, 9)]
LATE = ["FuzzMongoWire", "FuzzMySQLResponseMixing", "FuzzPgxDataRow"]


def write_day(wd, day, taken_fns, all_fns, err_rows=(), old_ts=None):
    d = os.path.join(wd, day)
    os.makedirs(d)
    with open(os.path.join(d, "fns.tsv"), "w") as f:
        for fn in all_fns:
            f.write("%s\t5\t%d\n" % (fn, 5 if fn in taken_fns else 0))
    with open(os.path.join(d, "results.tsv"), "w") as f:
        for i, (v, det) in enumerate(err_rows):
            f.write("rig/%s/20261208T000000Z/in%d\t%s\t0/0\t-\t%s\n" % ("FuzzA01", i, v, det))
    with open(os.path.join(d, "cand.tsv"), "w") as f:
        for fn in all_fns[:2]:
            f.write("keyorix\t%s\t%s\tsig\tkey\tAAAA\n" % (fn, old_ts or "20261208T000000Z"))


class Blindness(unittest.TestCase):
    def fixture_blind(self, wd):
        allf = EARLY + LATE
        errs = [("ERROR", "rc=124 timed out"), ("ERROR", "build failed"), ("NOT-REPRODUCED", "-"), ("NO_TARGET", "-")]
        for day in ("2026-12-08", "2026-12-09", "2026-12-10"):
            write_day(wd, day, EARLY, allf, errs)

    def test_2026_12_08_to_10_blindness_warns(self):
        with tempfile.TemporaryDirectory() as wd:
            self.fixture_blind(wd)
            w = P.warnings(wd, dt.date(2026, 12, 10))
            self.assertEqual(len(w), 1, w)
            self.assertTrue(w[0].startswith("WARN coverage"))
            for fn in LATE:
                self.assertIn(fn, w[0])
            self.assertNotIn("FuzzA01", w[0])
            ln = P.line(P.day_report(wd, dt.date(2026, 12, 10)))
            self.assertIn("reached 8 of 11", ln)
            self.assertIn("timeout 1", ln); self.assertIn("build 1", ln); self.assertIn("no-target 1", ln)

    def test_green_full_reach_no_warning(self):
        with tempfile.TemporaryDirectory() as wd:
            allf = EARLY + LATE
            for day in ("2026-12-09", "2026-12-10"):
                write_day(wd, day, allf, allf)
            self.assertEqual(P.warnings(wd, dt.date(2026, 12, 10)), [])

    def test_one_bad_day_is_not_two_in_a_row(self):
        with tempfile.TemporaryDirectory() as wd:
            allf = EARLY + LATE
            write_day(wd, "2026-12-09", allf, allf)
            write_day(wd, "2026-12-10", EARLY, allf)
            self.assertEqual(P.warnings(wd, dt.date(2026, 12, 10)), [])

    def test_missing_day_is_no_data_not_a_warning_of_blindness(self):
        with tempfile.TemporaryDirectory() as wd:
            write_day(wd, "2026-12-10", EARLY, EARLY + LATE)
            w = P.warnings(wd, dt.date(2026, 12, 10))
            self.assertEqual(len(w), 1)
            self.assertIn("no data for 2026-12-09", w[0])
            self.assertFalse(w[0].startswith("WARN"))

    def test_stuck_entries_older_than_limit(self):
        with tempfile.TemporaryDirectory() as wd:
            write_day(wd, "2026-12-10", ["F1"], ["F1"], old_ts="20261001T000000Z")
            write_day(wd, "2026-12-09", ["F1"], ["F1"], old_ts="20261001T000000Z")
            r = P.day_report(wd, dt.date(2026, 12, 10))
            self.assertEqual(r["stuck"], 1)
            self.assertTrue(any("older than 30 days" in x for x in P.warnings(wd, dt.date(2026, 12, 10))))

    def test_cli_exit_code_and_no_bytes_column_is_printed(self):
        with tempfile.TemporaryDirectory() as wd:
            self.fixture_blind(wd)
            p = subprocess.run([sys.executable, os.path.join(REPO, "registry", "fz_pipecov.py"), wd, "2026-12-10"],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 2)
            self.assertNotIn("AAAA", p.stdout)


class FixtureMatchesTheScript(unittest.TestCase):
    def test_file_names_and_columns_come_from_the_orch_script(self):
        src = open(os.path.join(REPO, "ops", "fz-unverified-orch.sh")).read()
        for needle in ("fns.tsv", "results.tsv", "cand.tsv", "NO_TARGET", "build failed", "rc="):
            self.assertIn(needle, src)


if __name__ == "__main__":
    unittest.main()
