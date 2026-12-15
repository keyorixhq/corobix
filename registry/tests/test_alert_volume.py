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


LOG = ("2026-12-12T08:00:00Z\tcls-a\ttgt-1\tsent\n2026-12-12T09:00:00Z\tcls-a\ttgt-1\tsuppressed\n"
       "2026-12-12T09:30:00Z\tcls-a\ttgt-2\tsent\n2026-12-12T10:00:00Z\tcls-b\ttgt-1\tsent\n"
       "2026-12-13T01:00:00Z\tcls-a\ttgt-1\tsent\n")


def log_file(d, text=LOG):
    p = os.path.join(d, "l.tsv")
    open(p, "w").write(text)
    return p


class PerTargetAndBudget(unittest.TestCase):
    def test_counts_per_day_per_class_and_per_target(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = run([log_file(d)])
        self.assertEqual(rc, 0)
        self.assertIn("2026-12-12\tcls-a\t2\t1", out)
        self.assertIn("2026-12-12\tcls-b\t1\t0", out)
        self.assertIn("2026-12-12\tcls-a\ttgt-1\t1\t1", out)   # per target: day, class, target, sent, suppressed
        self.assertIn("2026-12-12\tcls-a\ttgt-2\t1\t0", out)
        self.assertIn("2026-12-12\tcls-b\ttgt-1\t1\t0", out)
        self.assertIn("2026-12-13\tcls-a\ttgt-1\t1\t0", out)

    def test_within_budget_prints_no_warning(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = run([log_file(d)])   # 3 sent on 12-12, default budget 5
        self.assertNotIn("WARN", out)

    def test_more_than_the_daily_budget_prints_a_warning_line(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = run(["--budget", "2", log_file(d)])
        warn = [l for l in out.splitlines() if l.startswith("WARN")]
        self.assertEqual(rc, 0)
        self.assertEqual(len(warn), 1, out)
        self.assertIn("2026-12-12", warn[0])
        self.assertIn("3 alerts sent", warn[0])
        self.assertIn("budget 2", warn[0])

    def test_exactly_the_budget_is_not_a_warning_and_suppressed_ones_do_not_count(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = run(["--budget", "3", log_file(d)])
        self.assertNotIn("WARN", out)

    def test_bad_budget_is_an_input_error_not_a_silent_default(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = run(["--budget", "x", log_file(d)])
        self.assertEqual(rc, 2)
        self.assertIn("budget", out)


if __name__ == "__main__":
    unittest.main()
