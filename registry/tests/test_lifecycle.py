import copy, datetime as dt, io, json, os, sys, tempfile, unittest, contextlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_lifecycle as L

TODAY = dt.date(2026, 12, 12)
T = L.load_table()


def rec(**lc):
    return {"id": "KFZ-2026-900", "disposition": "active", "dates": {"found": "2026-12-01"}, "lifecycle": lc}


def kinds(r, today=TODAY):
    return [k for k, _ in L.record_violations(r, today, T)]


class Table(unittest.TestCase):
    def test_shipped_table_is_clean(self):
        self.assertEqual(L.table_errors(T), [])

    def test_every_state_and_transition_has_a_consumer(self):
        for s, v in T["states"].items():
            self.assertTrue(v["consumers"], s)
        for t in T["transitions"]:
            self.assertTrue(t["consumers"], t)

    def test_red_transition_without_consumer_fails(self):
        bad = copy.deepcopy(T)
        bad["transitions"][2]["consumers"] = []
        errs = L.table_errors(bad)
        self.assertTrue(any("unverified -> classified: no consumer" in e for e in errs), errs)

    def test_red_state_without_consumer_fails(self):
        bad = copy.deepcopy(T)
        del bad["states"]["classified"]["consumers"]
        self.assertTrue(any("state classified: no consumer" in e for e in L.table_errors(bad)))

    def test_red_consumer_job_must_exist(self):
        bad = copy.deepcopy(T)
        bad["states"]["closed"]["consumers"] = [{"kind": "job", "ref": "ops/no-such-job.sh"}]
        self.assertTrue(any("does not exist" in e for e in L.table_errors(bad)))

    def test_red_state_nobody_transitions_into(self):
        bad = copy.deepcopy(T)
        bad["transitions"] = [t for t in bad["transitions"] if t["to"] != "closed"]
        self.assertTrue(any("state closed has no transition into it" in e for e in L.table_errors(bad)))

    def test_unknown_flaky_is_not_a_state(self):
        bad = copy.deepcopy(T)
        bad["states"]["unknown-flaky"] = {"consumers": [{"kind": "person", "ref": "x"}]}
        self.assertTrue(any("unknown-flaky must not be a state" in e for e in L.table_errors(bad)))


class Records(unittest.TestCase):
    def test_unknown_flaky_final_is_rejected(self):
        self.assertIn("violation", kinds(rec(state="unknown-flaky")))
        r = rec(state="classified"); r["status"] = "unknown-flaky"
        self.assertIn("violation", kinds(r))
        r = {"id": "K", "disposition": "active", "verdict": "unknown-flaky"}   # no lifecycle block at all
        self.assertIn("violation", kinds(r))

    def test_unverified_needs_recheck_by(self):
        self.assertIn("violation", kinds(rec(state="unverified")))
        self.assertEqual(kinds(rec(state="unverified", recheck_by="2026-12-31")), [])

    def test_recheck_limits_30_and_7_days(self):
        self.assertEqual(kinds(rec(state="unverified", since="2026-12-10", recheck_by="2027-01-09")), [])
        self.assertEqual(kinds(rec(state="unverified", since="2026-12-10", recheck_by="2027-01-10")), ["violation"])
        self.assertEqual(kinds(rec(state="unverified", since="2026-12-10", protocol=True, recheck_by="2026-12-17")), [])
        self.assertEqual(kinds(rec(state="unverified", since="2026-12-10", protocol=True, recheck_by="2026-12-18")), ["violation"])
        self.assertEqual(L.default_recheck_by(dt.date(2026, 12, 10), False), dt.date(2027, 1, 9))
        self.assertEqual(L.default_recheck_by(dt.date(2026, 12, 10), True), dt.date(2026, 12, 17))

    def test_overdue(self):
        self.assertEqual(kinds(rec(state="unverified", since="2026-11-20", recheck_by="2026-12-10")), ["overdue"])

    def test_terminal_state_needs_structured_verdict_or_legacy(self):
        self.assertEqual(kinds(rec(state="confirmed")), ["violation"])
        v = {"method": "cold-input", "commit": "abc1234", "runs": 3, "date": "2026-12-11"}
        self.assertEqual(kinds(rec(state="confirmed", verdict=v)), [])
        self.assertEqual(kinds(rec(state="confirmed", legacy=True)), [])

    def test_disposition_must_match_state(self):
        r = rec(state="classified"); r["disposition"] = "false-positive"
        self.assertIn("violation", kinds(r))

    def test_closed_needs_reason_and_date(self):
        self.assertEqual(kinds(rec(state="closed")), ["violation"])
        self.assertEqual(kinds(rec(state="closed", closed_by="fix+regression test", closed_date="2026-12-11")), [])

    def test_unknown_state(self):
        self.assertEqual(kinds(rec(state="pending")), ["violation"])

    def test_record_without_block_is_not_judged(self):
        self.assertEqual(kinds({"id": "K", "disposition": "active"}), [])


class Cli(unittest.TestCase):
    def test_read_only_and_lists_violations(self):
        with tempfile.TemporaryDirectory() as d:
            fd = os.path.join(d, "findings"); os.makedirs(fd)
            r = rec(state="unknown-flaky"); r["id"] = "KFZ-2026-900"
            p = os.path.join(fd, "KFZ-2026-900.json")
            with open(p, "w") as f:
                json.dump(r, f)
            before = open(p, "rb").read(); mt = os.stat(p).st_mtime_ns

            class Fz:
                @staticmethod
                def load():
                    out = json.load(open(p)); out["_path"] = p; return [out]
                @staticmethod
                def today():
                    return TODAY
                @staticmethod
                def save(r):
                    raise AssertionError("lifecycle-check must never save")
            class A: day = None
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = L.run(Fz, A)
            self.assertEqual(rc, 1)
            self.assertIn("KFZ-2026-900", out.getvalue())
            self.assertEqual(open(p, "rb").read(), before)
            self.assertEqual(os.stat(p).st_mtime_ns, mt)
            self.assertEqual(os.listdir(fd), ["KFZ-2026-900.json"])


if __name__ == "__main__":
    unittest.main()
