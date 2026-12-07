import copy, datetime as dt, os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz
from helpers import TempRepo, write

TODAY = fz.today()
OLD = (TODAY - dt.timedelta(days=40)).isoformat()
RECENT = (TODAY - dt.timedelta(days=3)).isoformat()


def rec(i, security=None, scope="upstream", dates=None, last=None, progression=True, disposition="active", **kw):
    r = {"id": "KFZ-2026-%03d" % i, "title": "t%d" % i, "module": "m%d" % i, "scope": scope, "class": "c",
         "severity": "unrated", "disposition": disposition, "dates": dates or {"found": OLD}, "notes": "n",
         "_path": "/x/findings/KFZ-2026-%03d.json" % i}
    if security is not None:
        r["security"] = security
    if progression:
        r["progression"] = {"kind": "script", "script": "s.sh"}
        if last:
            r["progression"]["last"] = {"checked_at": RECENT, "latest_version": "v2", "latest_result": last,
                                        "control_result": "reproduced"}
    r.update(kw)
    return r


REP = {"found": OLD, "reproduced": OLD}
VULNS = [
    rec(1, dates={"found": OLD, "reproduced": OLD, "reported": OLD, "acknowledged": OLD, "fixed": OLD},
        progression=False),
    rec(2, dates={"found": OLD}, progression=False),
]
DEFECTS = [
    rec(10, False, dates=dict(REP, reported=OLD), last="still present"),                 # counted, reported
    rec(11, False, dates=dict(REP), progression=False),                                 # unverified: no progression
    rec(12, False, dates=dict(REP), last="not reproduced"),                             # not present at latest
    rec(13, False, dates=dict(REP, reported=OLD, fixed=OLD), last="not reproduced"),    # counted, reported, fixed
    rec(14, False, scope="first-party", dates=dict(REP, reported=OLD), progression=False),  # counted first-party
    rec(15, False, scope="first-party", dates={"found": OLD}, progression=False),       # not reproduced: not counted
    rec(16, False, dates=dict(REP), last="not run"),                                    # inconclusive: unverified
    rec(17, False, dates=dict(REP), last="still present", disposition="withdrawn"),     # inactive: neither block
]


class DefectCounters(unittest.TestCase):
    def test_two_blocks_exact(self):
        recs = VULNS + DEFECTS
        dc = fz.defect_counters(recs)
        self.assertEqual(dc["upstream"], {"found": 2, "reported": 2, "fixed": 1})
        self.assertEqual(dc["first-party"], {"found": 1, "reported": 1, "fixed": 0})
        self.assertEqual(dc["unverified"], ["KFZ-2026-011", "KFZ-2026-016"])
        self.assertEqual(dc["not-present"], ["KFZ-2026-012"])
        c = fz.counters(recs)
        self.assertEqual((c["found"], c["reproduced"], c["reported"], c["acknowledged"], c["fixed"], c["public"]),
                         (2, 1, 1, 1, 1, 0))
        self.assertEqual(c["other"], 1)   # only the withdrawn defect sits in neither block

    def test_defects_never_change_vulnerability_counters(self):
        self.assertEqual(fz.counters(VULNS), {**fz.counters(VULNS + DEFECTS), "other": 0})
        self.assertEqual(fz.defect_counters(VULNS)["upstream"], {"found": 0, "reported": 0, "fixed": 0})

    def test_rendered_blocks(self):
        txt = "\n".join(fz.counter_lines(VULNS + DEFECTS))
        self.assertIn("Vulnerabilities", txt)
        self.assertIn("Defects", txt)
        self.assertIn("upstream: found 2 | reported 2 | fixed 1", txt)
        self.assertIn("first-party: found 1 | reported 1 | fixed 0", txt)
        self.assertIn("unverified (excluded from the counts): KFZ-2026-011, KFZ-2026-016", txt)

    def test_deadline_none_for_defects(self):
        r = copy.deepcopy(DEFECTS[0])
        self.assertIsNone(fz.deadline(r))
        r["deadline_override"] = (TODAY + dt.timedelta(days=5)).isoformat()
        self.assertIsNone(fz.deadline(r))
        v = copy.deepcopy(VULNS[1])
        v["dates"]["reported"] = RECENT
        self.assertIsNotNone(fz.deadline(v))

    def test_due_has_no_deadline_for_defects_but_flags_unreported(self):
        items = fz.due_items(DEFECTS, 365)
        texts = [t for _, _, t in items]
        self.assertFalse(any(t.startswith("DEADLINE") for t in texts))
        flagged = [fid for _, fid, t in items if t.startswith("DEFECT unreported")]
        self.assertEqual(flagged, ["KFZ-2026-011", "KFZ-2026-012", "KFZ-2026-015", "KFZ-2026-016"])
        young = rec(20, False, dates={"found": RECENT}, progression=False)
        self.assertEqual([t for _, _, t in fz.due_items([young], 365)], [])

    def test_check_rejects_security_false_without_note(self):
        bad = rec(30, False, progression=False, notes="")
        ok = rec(31, False, progression=False, notes="", security_note="plain functional bug")
        errs, _ = fz.check([bad, ok])
        self.assertTrue(any("KFZ-2026-030: security:false requires a note" in e for e in errs))
        self.assertFalse(any("KFZ-2026-031" in e and "requires a note" in e for e in errs))
        errs, _ = fz.check([rec(32, "no", progression=False)])
        self.assertTrue(any("security must be true or false" in e for e in errs))

    def test_cli_counters_and_render(self):
        repo = TempRepo()
        try:
            for r in VULNS + DEFECTS:
                x = {k: v for k, v in r.items() if k != "_path"}
                repo.add_record(x)
            rc, out = repo.fz("counters")
            self.assertEqual(rc, 0, out)
            self.assertIn("Defects", out)
            repo.fz("render")
            with open(os.path.join(repo.reg, "VIEW.md")) as f:
                view = f.read()
            self.assertIn("## Vulnerabilities", view)
            self.assertIn("## Defects", view)
        finally:
            repo.cleanup()


if __name__ == "__main__":
    unittest.main()
