import importlib.util, io, os, contextlib, tempfile, unittest

P = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "ops", "alert-volume.py")
spec = importlib.util.spec_from_file_location("alert_volume", P)
V = importlib.util.module_from_spec(spec); spec.loader.exec_module(V)


def run(args):
    o = io.StringIO()
    with contextlib.redirect_stdout(o):
        rc = V.main(args)
    return rc, o.getvalue()


class Volume(unittest.TestCase):
    def test_no_input_says_what_is_missing_and_prints_no_numbers(self):
        rc, out = run([])
        self.assertEqual(rc, 2)
        self.assertIn("input missing", out)
        self.assertNotRegex(out, r"\t\d")

    def test_missing_file(self):
        rc, out = run(["/nonexistent/alerts.log"])
        self.assertEqual((rc, "input missing" in out), (2, True))

    def test_counts_by_day_and_class(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "l.tsv")
            open(p, "w").write("2026-12-12T08:00:00Z\ta\tt\tsent\n2026-12-12T09:00:00Z\ta\tt\tsuppressed\n"
                               "2026-12-12T09:00:00Z\tb\tt\tsent\n2026-12-13T01:00:00Z\ta\tt\tsent\nbad line\n")
            rc, out = run([p])
            self.assertEqual(rc, 0)
            self.assertIn("2026-12-12\ta\t1\t1", out)
            self.assertIn("2026-12-12\tb\t1\t0", out)
            self.assertIn("2026-12-13\ta\t1\t0", out)
            self.assertIn("1 malformed", out)


if __name__ == "__main__":
    unittest.main()
