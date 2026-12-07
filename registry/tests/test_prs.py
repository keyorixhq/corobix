import copy, glob, json, os, stat, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz
from helpers import REG, DATA, HAVE_DATA, NEED_DATA, TempRepo, write

URL = "https://github.com/keyorixhq/keyorix/pull/%d"


def pr(n, state="OPEN", repo="keyorixhq/keyorix", **kw):
    return dict({"repo": repo, "number": n, "state": state, "url": f"https://github.com/{repo}/pull/{n}"}, **kw)


def rec(i=1, **kw):
    r = {"id": "KFZ-2026-%03d" % i, "title": "t", "module": "keyorix", "scope": "first-party", "class": "c",
         "severity": "low", "disposition": "active", "dates": {"found": "2026-11-07"}, "notes": "n",
         "repro": {"private_path": "registry/notes/x.md"}, "_path": "/x/findings/KFZ-2026-%03d.json" % i}
    r.update(kw)
    return r


def errs(r):
    return fz.check([r])[0]


class Schema(unittest.TestCase):
    @unittest.skipUnless(HAVE_DATA, NEED_DATA)
    def test_committed_records_stay_valid(self):
        recs = []
        for p in sorted(glob.glob(os.path.join(DATA, "findings", "KFZ-*.json"))):
            with open(p) as f:
                r = json.load(f)
            r["_path"] = p
            recs.append(r)
        self.assertGreaterEqual(len(recs), 43)
        self.assertEqual(fz.check(recs)[0], [])

    def test_new_fields_are_optional(self):
        recs = []
        for p in sorted(glob.glob(os.path.join(DATA, "findings", "KFZ-*.json"))):
            with open(p) as f:
                r = json.load(f)
            r.pop("source", None)
            r.pop("fix_prs", None)
            r["_path"] = p
            recs.append(r)
        self.assertEqual(fz.check(recs)[0], [])

    def test_source(self):
        for s in fz.SOURCES:
            self.assertEqual(errs(rec(source=s)), [])
        self.assertTrue(any("source must be" in e for e in errs(rec(source="pentest"))))
        self.assertTrue(any("source must be" in e for e in errs(rec(source=None))))

    def test_fix_prs_valid(self):
        self.assertEqual(errs(rec(fix_prs=[pr(4022), pr(88, repo="keyorixhq/keyorix-sdks", note="python")])), [])
        self.assertEqual(errs(rec(fix_prs=[])), [])

    def test_fix_prs_invalid(self):
        cases = [
            ("not-a-list", "must be a list"),
            (["x"], "must be an object"),
            ([pr(1, repo="keyorix")], "repo must be owner/name"),
            ([dict(pr(1), number=0)], "positive integer"),
            ([dict(pr(1), number="1")], "positive integer"),
            ([dict(pr(1), number=True)], "positive integer"),
            ([pr(1, state="open")], "state must be one of"),
            ([pr(1, state="DRAFT")], "state must be one of"),
            ([dict(pr(1), url=URL % 2)], "url must be"),
            ([dict(pr(1), url="http://github.com/keyorixhq/keyorix/pull/1")], "url must be"),
            ([pr(1), pr(1, state="MERGED")], "duplicate PR"),
            ([dict(pr(1), title="x")], "unknown keys"),
            ([dict(pr(1), repo=["a/b"])], "repo must be owner/name"),
        ]
        for val, want in cases:
            e = errs(rec(fix_prs=val))
            self.assertTrue(any(want in x for x in e), (val, e))

    def test_merged_without_fixed_warns_never_errors(self):
        e, w = fz.check([rec(fix_prs=[pr(1, "MERGED")])])
        self.assertEqual(e, [])
        self.assertTrue(any("MERGED but dates.fixed" in x for x in w))
        r = rec(fix_prs=[pr(1, "MERGED")], dates={"found": "2026-11-07", "fixed": "2026-11-08"})
        self.assertFalse(any("MERGED" in x for x in fz.check([r])[1]))
        self.assertFalse(any("MERGED" in x for x in fz.check([rec(fix_prs=[pr(1)])])[1]))

    def test_private_repro_paths(self):
        ok = rec(repro={"private_path": "~/proj/pg-differential-private/FINDINGS.md"})
        self.assertFalse(any("outside allowed" in x for x in errs(ok)))
        for bad in ("~/proj/keyorix/docs/x.md", "~/Desktop/private/x", "/tmp/x-private/y", "~/proj/a/b-private/x"):
            self.assertTrue(any("outside allowed" in x for x in errs(rec(repro={"private_path": bad}))), bad)


class SyncPRs(unittest.TestCase):
    def setUp(self):
        self.t = TempRepo()
        a = rec(1, fix_prs=[pr(4022), pr(4013, note="query half")])
        b = rec(2, fix_prs=[pr(88, repo="keyorixhq/keyorix-sdks")], dates={"found": "2026-11-07", "fixed": "2026-11-08"})
        c = rec(3)
        for r in (a, b, c):
            r = dict(r); r.pop("_path")
            self.t.add_record(r)
        self.before = copy.deepcopy(self.t.records())
        self.live = os.path.join(self.t.root, "live.json")
        write(self.live, json.dumps([
            {"number": 4022, "state": "OPEN", "mergedAt": None, "url": URL % 4022},
            {"number": 4013, "state": "MERGED", "mergedAt": "2026-11-07T01:28:28Z", "url": URL % 4013},
            {"number": 88, "state": "MERGED", "mergedAt": "2026-11-08T10:00:00Z",
             "url": "https://github.com/keyorixhq/keyorix-sdks/pull/88"}]))

    def tearDown(self):
        self.t.cleanup()

    def test_dry_run_writes_nothing(self):
        rc, out = self.t.fz("sync-prs", "--from-json", self.live)
        self.assertEqual(rc, 0, out)
        self.assertIn("KFZ-2026-001 keyorixhq/keyorix#4013: OPEN -> MERGED (merged 2026-11-07)  CHANGED", out)
        self.assertIn("KFZ-2026-001 keyorixhq/keyorix#4022: OPEN -> OPEN", out)
        self.assertIn("would update 2", out)
        self.assertEqual(self.t.records(), self.before)

    def test_apply_writes_state_only_and_never_dates_fixed(self):
        rc, out = self.t.fz("sync-prs", "--from-json", self.live, "--apply")
        self.assertEqual(rc, 0, out)
        after = self.t.records()
        self.assertEqual(after["KFZ-2026-001"]["fix_prs"][1]["state"], "MERGED")
        self.assertEqual(after["KFZ-2026-001"]["fix_prs"][1]["note"], "query half")
        self.assertNotIn("fixed", after["KFZ-2026-001"]["dates"])
        self.assertIn("suggest: python3 fz.py set KFZ-2026-001 dates.fixed='\"2026-11-07\"'", out)
        # a record that already has dates.fixed gets no suggestion, but its state is still refreshed
        self.assertNotIn("set KFZ-2026-002", out)
        self.assertEqual(after["KFZ-2026-002"]["fix_prs"][0]["state"], "MERGED")
        self.assertEqual(after["KFZ-2026-002"]["dates"]["fixed"], "2026-11-08")
        # nothing else changed
        for k in after:
            a, b = copy.deepcopy(after[k]), copy.deepcopy(self.before[k])
            for r in (a, b):
                for p in r.get("fix_prs", []):
                    p.pop("state")
            self.assertEqual(a, b)
        rc, out = self.t.fz("check")
        self.assertEqual(rc, 0, out)

    def test_id_filter_and_missing_pr_is_an_error(self):
        write(self.live, json.dumps([{"number": 4022, "state": "CLOSED", "url": URL % 4022}]))
        rc, out = self.t.fz("sync-prs", "--from-json", self.live, "--id", "KFZ-2026-001", "--apply")
        self.assertEqual(rc, 1, out)
        self.assertIn("#4013: ERROR not in --from-json file", out)
        self.assertNotIn("KFZ-2026-002", out)
        self.assertEqual(self.t.records()["KFZ-2026-001"]["fix_prs"][0]["state"], "CLOSED")
        rc, out = self.t.fz("sync-prs", "--from-json", self.live, "--id", "KFZ-2026-003")
        self.assertEqual(rc, 1, out)

    def test_gh_subprocess(self):
        gh = os.path.join(self.t.root, "fakegh")
        log = os.path.join(self.t.root, "gh.log")
        write(gh, "#!/bin/sh\n"
                  f"echo \"$@\" >> {log}\n"
                  "case \"$3\" in 4013) echo '{\"number\":4013,\"state\":\"MERGED\",\"mergedAt\":\"2026-11-07T01:28:28Z\"}';;\n"
                  "  88) echo boom >&2; exit 4;;\n"
                  "  *) echo '{\"number\":4022,\"state\":\"OPEN\"}';; esac\n")
        os.chmod(gh, stat.S_IRWXU)
        rc, out = self.t.fz("sync-prs", "--gh", gh)
        self.assertEqual(rc, 1, out)
        self.assertIn("OPEN -> MERGED", out)
        self.assertIn("keyorix-sdks#88: ERROR", out)
        with open(log) as f:
            calls = f.read().splitlines()
        self.assertIn("pr view 4022 -R keyorixhq/keyorix --json number,state,mergedAt,url", calls)
        self.assertTrue(all(c.startswith("pr view ") for c in calls))   # read-only: never anything but pr view
        self.assertEqual(self.t.records(), self.before)                  # dry-run
        r = rec(6, fix_prs=[pr(4022)]); r.pop("_path")
        self.t.add_record(r)
        os.remove(log)
        self.t.fz("sync-prs", "--gh", gh)
        with open(log) as f:
            self.assertEqual(sum("pr view 4022 " in c for c in f.read().splitlines()), 1)   # shared PR queried once

    def test_invalid_fix_prs_refused_before_any_query(self):
        r = rec(4, fix_prs=[pr(1, state="bogus")]); r.pop("_path")
        self.t.add_record(r)
        rc, out = self.t.fz("sync-prs", "--gh", "/nonexistent/gh")
        self.assertEqual(rc, 1, out)
        self.assertIn("state must be one of", out)

    def test_render_shows_source_and_fix_prs(self):
        r = rec(5, source="differential", fix_prs=[pr(4027, note="n1")]); r.pop("_path")
        self.t.add_record(r)
        rc, out = self.t.fz("render")
        self.assertEqual(rc, 0, out)
        with open(os.path.join(self.t.reg, "VIEW.md")) as f:
            v = f.read()
        self.assertIn("- source: differential", v)
        self.assertIn("- fix PR: keyorixhq/keyorix#4027 OPEN " + URL % 4027 + " (n1)", v)


if __name__ == "__main__":
    unittest.main()
