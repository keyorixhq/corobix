import os, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_attach, fz_intake


def mk(root, rel):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write("go test fuzz v1\nstring(\"x\")\n")


class Plan(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.root = os.path.join(self.d, "crashers")
        base = "keyorix/pkg_a/FuzzOne"
        for h in ("aaaa", "bbbb"):
            mk(self.root, f"{base}/{h}")
        mk(self.root, "keyorix/pkg_b/FuzzNew/cccc")
        mk(self.root, f"{base}/seed_x")
        mk(self.root, "upstream-wave1/m/FuzzW/dddd")
        self.cidx = {"crashers/keyorix/pkg_a/FuzzOne/aaaa": "KFZ-2026-001"}
        self.recs = [{"id": "KFZ-2026-001", "crashers": ["crashers/keyorix/pkg_a/FuzzOne/aaaa"]}]

    def plan(self, recs=None, cidx=None):
        entries, _ = fz_intake.discover(self.root, None)
        return fz_attach.plan(entries, self.d, self.recs if recs is None else recs, self.cidx if cidx is None else cidx)

    def test_sibling_is_attached_and_new_func_is_listed(self):
        att, amb, un, io = self.plan()
        self.assertEqual([(r, i) for r, i, _ in att], [("crashers/keyorix/pkg_a/FuzzOne/bbbb", "KFZ-2026-001")])
        self.assertEqual(un, ["crashers/keyorix/pkg_b/FuzzNew/cccc"])
        self.assertEqual(amb, [])

    def test_seed_files_and_wave1_are_left_alone(self):
        att, amb, un, io = self.plan()
        names = [r for r, _, _ in att] + un
        self.assertFalse(any("seed_x" in n or "upstream-wave1" in n for n in names))

    def test_two_records_make_it_ambiguous(self):
        mk(self.root, "keyorix/pkg_a/FuzzOne/eeee")
        recs = self.recs + [{"id": "KFZ-2026-002", "crashers": [], "repro": {"private_path": "crashers/keyorix/pkg_a/FuzzOne/eeee (note)"}}]
        att, amb, un, io = self.plan(recs)
        self.assertEqual(att, [])
        self.assertEqual(amb[0][1], ["KFZ-2026-001", "KFZ-2026-002"])

    def test_already_covered_input_is_skipped(self):
        cidx = dict(self.cidx, **{"crashers/keyorix/pkg_a/FuzzOne/bbbb": "KFZ-2026-001"})
        att, amb, un, io = self.plan(cidx=cidx)
        self.assertEqual(att, [])

    def test_dir_level_private_path_is_indexed_not_attached(self):
        recs = [{"id": "KFZ-2026-001", "crashers": [], "repro": {"private_path": "crashers/keyorix/pkg_a/FuzzOne"}}]
        att, amb, un, io = self.plan(recs, cidx={})
        self.assertEqual(att, [])
        self.assertEqual(sorted(r for r, _ in io), ["crashers/keyorix/pkg_a/FuzzOne/aaaa", "crashers/keyorix/pkg_a/FuzzOne/bbbb"])

    def test_umbrella_ref_covers_nothing(self):
        recs = [{"id": "KFZ-2026-093", "crashers": [], "repro": {"private_path": "crashers/keyorix"}}]
        att, amb, un, io = self.plan(recs, cidx={})
        self.assertEqual((att, io), ([], []))
        self.assertIn("crashers/keyorix/pkg_a/FuzzOne/aaaa", un)

    def test_rows_never_touch_records_and_carry_hash(self):
        att, amb, un, io = self.plan()
        rs = fz_attach.rows(self.d, att, amb, un, "2026-12-08")
        r = rs["crashers/keyorix/pkg_a/FuzzOne/bbbb"]
        self.assertEqual((r["status"], r["candidates"], r["fn"]), ("candidate", ["KFZ-2026-001"], "FuzzOne"))
        self.assertEqual(len(r["sha256"]), 64)
        self.assertEqual(rs["crashers/keyorix/pkg_b/FuzzNew/cccc"]["status"], "unattributed")
        self.assertEqual(self.recs, [{"id": "KFZ-2026-001", "crashers": ["crashers/keyorix/pkg_a/FuzzOne/aaaa"]}])

    def test_rows_are_known_next_time(self):
        entries, _ = fz_intake.discover(self.root, None)
        att, amb, un, io = fz_attach.plan(entries, self.d, self.recs, self.cidx, known={"crashers/keyorix/pkg_a/FuzzOne/bbbb": {}})
        self.assertEqual(att, [])


if __name__ == "__main__":
    unittest.main()
