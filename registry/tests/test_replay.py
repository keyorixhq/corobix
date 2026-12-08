import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_replay

P = "crashers/keyorix/pkg_a/FuzzOne/"


def rows():
    return {P + "aaaa": {"status": "candidate", "candidates": ["KFZ-2026-001"]},
            P + "bbbb": {"status": "unattributed", "candidates": []},
            P + "cccc": {"status": "candidate", "candidates": ["KFZ-2026-002"]},
            "crashers/libs-extra/pkg/FuzzX/dddd": {"status": "unattributed", "candidates": []},
            P + "eeee": {"status": "confirmed", "candidates": ["KFZ-2026-001"]}}


RECS = [{"id": "KFZ-2026-001", "disposition": "active", "dates": {"fixed": "2026-12-05"}},
        {"id": "KFZ-2026-002", "disposition": "active", "dates": {}}]


class Replay(unittest.TestCase):
    def test_targets_skip_confirmed_and_projects_without_a_runner_tree(self):
        self.assertEqual([t[3] for t in fz_replay.targets(rows())], ["aaaa", "bbbb", "cccc"])

    def test_parse_reads_runner_lines_and_ignores_noise(self):
        txt = "main 1\nFuzzOne aaaa\tFAIL\t3/3\tpkg\t0\tboom\nFuzzOne bbbb\tPASS\t0/3\tpkg\t0\t-\nbash: line 1: git: command not found\n"
        self.assertEqual(fz_replay.parse(txt), {("FuzzOne", "aaaa"): "FAIL", ("FuzzOne", "bbbb"): "PASS"})

    def test_events(self):
        r = rows()
        ev = fz_replay.apply(r, RECS, {("FuzzOne", "aaaa"): "FAIL", ("FuzzOne", "bbbb"): "FAIL", ("FuzzOne", "cccc"): "FAIL"}, "abc", "2026-12-08")
        self.assertEqual([e[0] for e in ev], ["ALERT", "NEW", "OPEN"])
        self.assertEqual(r[P + "aaaa"]["replays"], [{"date": "2026-12-08", "main": "abc", "verdict": "FAIL"}])

    def test_pass_records_a_verdict_and_no_event(self):
        r = rows()
        self.assertEqual(fz_replay.apply(r, RECS, {("FuzzOne", "aaaa"): "PASS"}, "abc", "2026-12-08"), [])
        self.assertEqual(r[P + "aaaa"]["replays"][0]["verdict"], "PASS")

    def test_only_the_last_verdicts_are_kept(self):
        r = rows()
        for i in range(6):
            fz_replay.apply(r, RECS, {("FuzzOne", "aaaa"): "PASS"}, "m%d" % i, "2026-12-0%d" % (i + 1))
        self.assertEqual([x["main"] for x in r[P + "aaaa"]["replays"]], ["m2", "m3", "m4", "m5"])


if __name__ == "__main__":
    unittest.main()
