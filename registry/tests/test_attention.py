import datetime as dt, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_attention as A

LOC = "registry: fz.py lifecycle-check"


def dec(i):
    return {"kind": "decision", "text": "KFZ-2026-%03d confirmed and not handled" % i}


INFO = [{"kind": "info", "text": "86 active, 43 false-positive"}, {"kind": "info", "text": "fz-unverified ran"}]


class Attention(unittest.TestCase):
    def test_seven_decisions_collapse_to_one_line(self):
        out = A.render([dec(i) for i in range(7)] + INFO, n=5, list_location=LOC)
        fya = [l for l in out if l.startswith("fya:")]
        self.assertEqual(fya, ["fya: 7 items need a decision, list: %s" % LOC])
        self.assertEqual(out[1:], [i["text"] for i in INFO])

    def test_five_are_listed_individually(self):
        out = A.render([dec(i) for i in range(5)], n=5)
        self.assertEqual(len(out), 5)
        self.assertTrue(all(l.startswith("fya: KFZ-") for l in out))

    def test_six_is_above_default_n(self):
        self.assertEqual(len(A.render([dec(i) for i in range(6)])), 1)

    def test_info_has_no_prefix_and_cannot_fake_one(self):
        self.assertFalse(any(l.startswith("fya:") for l in A.render(INFO)))
        with self.assertRaises(ValueError):
            A.render([{"kind": "info", "text": "fya: sneaky"}])
        with self.assertRaises(ValueError):
            A.render([{"kind": "other", "text": "x"}])

    def test_decision_items_from_records(self):
        today = dt.date(2026, 12, 12)
        recs = [{"id": "K1", "disposition": "active", "lifecycle": {"state": "confirmed", "legacy": True}},
                {"id": "K2", "disposition": "active", "dates": {"found": "2026-11-20"},
                 "lifecycle": {"state": "unverified", "protocol": True, "since": "2026-11-20", "recheck_by": "2026-11-27"}},
                {"id": "K3", "disposition": "active", "dates": {"found": "2026-11-20"},
                 "lifecycle": {"state": "unverified", "since": "2026-11-20", "recheck_by": "2026-12-01"}}]
        txt = [i["text"] for i in A.decision_items(recs, today)]
        self.assertEqual(len(txt), 2)
        self.assertTrue(any("K1" in t for t in txt) and any("K2" in t for t in txt))


if __name__ == "__main__":
    unittest.main()
