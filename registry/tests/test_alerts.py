import datetime as dt, os, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_alerts as A

T0 = dt.datetime(2026, 12, 12, 8, 0, 0)
H = dt.timedelta(hours=1)
REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")


class Dedupe(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.s = os.path.join(self.d, "state.tsv")

    def send(self, text="boom", state="open", at=T0, cls="c", target="t"):
        return A.should_send(self.s, cls, target, state, text, now=at)

    def test_same_alert_twice_in_24h_is_one(self):
        self.assertTrue(self.send())
        self.assertFalse(self.send(at=T0 + 23 * H))

    def test_changed_text_is_new(self):
        self.send()
        self.assertTrue(self.send(text="boom 2", at=T0 + H))

    def test_changed_state_is_new(self):
        self.send()
        self.assertTrue(self.send(state="repro", at=T0 + H))

    def test_after_24h_is_new_and_window_restarts(self):
        self.send()
        self.assertTrue(self.send(at=T0 + 24 * H))
        self.assertFalse(self.send(at=T0 + 25 * H))

    def test_other_target_or_class_is_independent(self):
        self.send()
        self.assertTrue(self.send(target="t2"))
        self.assertTrue(self.send(cls="c2"))

    def test_text_is_not_stored(self):
        self.send(text="SECRET-LOOKING-TEXT")
        self.assertNotIn("SECRET", open(self.s).read())

    def test_corrupt_state_sends(self):
        open(self.s, "w").write("garbage\n\x00\x01\n")
        self.assertTrue(self.send())
        self.assertFalse(self.send(at=T0 + H))

    def test_clock_going_backwards_sends(self):
        self.send()
        self.assertTrue(self.send(at=T0 - H))

    def test_old_entries_are_pruned(self):
        self.send(target="old")
        self.send(target="new", at=T0 + dt.timedelta(days=8))
        self.assertNotIn("old", open(self.s).read())

    def test_log_counts_sent_and_suppressed(self):
        log = os.path.join(self.d, "log.tsv")
        A.should_send(self.s, "c", "t", "s", "x", now=T0, log=log)
        A.should_send(self.s, "c", "t", "s", "x", now=T0 + H, log=log)
        self.assertEqual([l.split("\t")[3] for l in open(log).read().split("\n") if l], ["sent", "suppressed"])

    def test_cli_exit_codes(self):
        def run(text):
            return subprocess.run([sys.executable, os.path.join(REPO, "registry", "fz_alerts.py"), self.s, "c", "t", "1"],
                                  input=text, text=True, capture_output=True).returncode
        self.assertEqual(run("a"), 0)
        self.assertEqual(run("a"), 3)
        self.assertEqual(run("b"), 0)


class OrchWiring(unittest.TestCase):
    """The notify() of ops/fz-unverified-orch.sh, extracted and run with a stub curl."""

    def test_identical_alert_with_other_day_is_posted_once(self):
        src = open(os.path.join(REPO, "ops", "fz-unverified-orch.sh")).read()
        a = src.index("notify() {")
        fn = src[a:src.index("|| true; }", a) + len("|| true; }")]
        with tempfile.TemporaryDirectory() as d:
            bindir = os.path.join(d, "bin"); os.makedirs(bindir)
            posts = os.path.join(d, "posts")
            with open(os.path.join(bindir, "curl"), "w") as f:
                f.write('#!/bin/sh\necho x >> "%s"\n' % posts)
            os.chmod(os.path.join(bindir, "curl"), 0o755)
            open(os.path.join(d, "url"), "w").write("http://stub.invalid/t")
            script = ('FU_NTFY_FILE=%s/url; FU_TOOLS=%s; FU_ALERT_STATE=%s/s.tsv; FU_ALERT_LOG=%s/l.tsv\n%s\n'
                      'day=2026-12-10; notify 4 warning "fz-unverified $day: 2 input(s) REPRODUCE"\n'
                      'day=2026-12-11; notify 4 warning "fz-unverified $day: 2 input(s) REPRODUCE"\n'
                      'day=2026-12-11; notify 4 warning "fz-unverified $day: 3 input(s) REPRODUCE"\n'
                      % (d, os.path.abspath(REPO), d, d, fn))
            subprocess.run(["bash", "-c", script], env=dict(os.environ, PATH=bindir + ":" + os.environ["PATH"]), check=True)
            self.assertEqual(len(open(posts).read().split()), 2)


if __name__ == "__main__":
    unittest.main()
