"""Tests for registry/eval/build_snapshots.py. Invented data only (ids KFZ-TEST-*), no real record, no go, no network.
Uses a throwaway git repo and temp dirs."""
import json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
EVAL = os.path.join(HERE, "..", "eval")
sys.path.insert(0, EVAL)
sys.path.insert(0, os.path.join(HERE, ".."))
import build_snapshots as bs
import triage_gt as gt
from helpers import rmtree, write

HASH = "sha256:" + "ab" * 32


def sh(cwd, *cmd, env=None):
    e = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
             GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    e.update(env or {})
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, check=True).stdout.strip()


class Tmp(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="bs-test-")
        self.addCleanup(rmtree, self.d)


class TestExtractCommit(unittest.TestCase):
    BODY = ("A fuzz run for `FuzzX` in `pkg` exited non-zero (rc=1, 2026-11-20T10:00:00Z).\n\n"
            "Reproduce on a checkout at this commit:\n\n```\ngo test -run='^FuzzX$' pkg\n```\n")

    def test_commit_on_marker_line(self):
        b = "Reproduce on a checkout at this commit: 0123456789abcdef0123456789abcdef01234567\n\nrest"
        self.assertEqual(bs.extract_commit(b), "0123456789abcdef0123456789abcdef01234567")

    def test_commit_in_following_lines(self):
        b = self.BODY.replace("```\ngo test", "```\ncommit 1a2b3c4d5e6f\ngo test")
        self.assertEqual(bs.extract_commit(b), "1a2b3c4d5e6f")

    def test_no_commit_in_body_gives_none(self):
        self.assertIsNone(bs.extract_commit(self.BODY))      # the go test line is not a commit
        self.assertIsNone(bs.extract_commit("no marker 0123456789abcdef0123"))
        self.assertIsNone(bs.extract_commit(None))

    def test_plain_word_is_not_a_commit(self):
        self.assertIsNone(bs.extract_commit("Reproduce on a checkout at this commit: defaced\n"))


class TestApproxCommit(Tmp):
    def test_last_commit_before_next_day_midnight(self):
        r = os.path.join(self.d, "r")
        os.makedirs(r)
        sh(r, "git", "init", "-q", "-b", "main")
        shas = {}
        for tag, date in (("a", "2026-11-03T12:00:00+0000"), ("b", "2026-11-04T23:59:00+0000"),
                          ("c", "2026-11-05T00:01:00+0000")):
            write(os.path.join(r, tag), tag)
            sh(r, "git", "add", ".")
            sh(r, "git", "commit", "-q", "-m", tag, env={"GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date})
            shas[tag] = sh(r, "git", "rev-parse", "HEAD")
        sh(r, "git", "update-ref", "refs/remotes/origin/main", "HEAD")
        self.assertEqual(bs.approx_commit(r, "2026-11-04"), shas["b"])     # found day itself is included
        self.assertEqual(bs.approx_commit(r, "2026-11-03"), shas["a"])
        self.assertIsNone(bs.approx_commit(r, "2026-11-01"))
        rec = {"id": "KFZ-TEST-1", "found": "2026-11-04", "issue": "7"}
        self.assertEqual(bs.choose_commit(rec, {}, r), (shas["b"], "approx"))
        issues = {"7": "Reproduce on a checkout at this commit: %s\n" % shas["a"]}
        self.assertEqual(bs.choose_commit(rec, issues, r), (shas["a"], "exact"))
        # issue present but its body names no commit: falls back to approx, recorded as approx
        self.assertEqual(bs.choose_commit(rec, {"7": "no commit here"}, r), (shas["b"], "approx"))


class TestScrub(unittest.TestCase):
    LOG = "\n".join([
        "--- FAIL: FuzzX/abc (0.00s)",
        "    x_test.go:12: O3/roundtrip: mismatch alloc_bytes=1500000 ceiling_bytes=1400000",
        "    seed: \"hello\"",
        "go test fuzz v1",
        "[]byte(\"AAAA\")",
        "int64(5)",
        "",
        "    dump 00112233445566778899aabbccddeeff00",
        "    digest sha256:" + "cd" * 32,
        "    colon dump 00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff",
        "FAIL",
    ])

    def test_block_literals_and_hex_run_removed(self):
        out = bs.scrub_log(self.LOG)
        self.assertNotIn("go test fuzz v1", out)
        self.assertNotIn("AAAA", out)
        self.assertNotIn("int64(5)", out)
        self.assertNotIn("hello", out)
        self.assertNotIn("00112233445566778899", out)
        self.assertNotIn("00:11:22:33", out)
        self.assertIn("sha256:" + "cd" * 32, out)            # a hash survives
        self.assertIn("O3/roundtrip", out)

    def test_tail_cap(self):
        big = "\n".join("line %05d plain text" % i for i in range(2000))
        out = bs.scrub_log(big)
        self.assertLessEqual(len(out), gt.MAX_LOG)
        self.assertIn("line 01999", out)
        self.assertNotIn("line 00000", out)

    def test_oracle_and_budget_parse(self):
        out = bs.scrub_log(self.LOG)
        self.assertEqual(bs.parse_oracle(out, "FuzzX"), "O3/roundtrip")
        self.assertEqual(bs.parse_budget(out), {"alloc_bytes": 1500000, "ceiling_bytes": 1400000})
        self.assertEqual(bs.parse_oracle("nothing here", "FuzzX"), "FuzzX")
        self.assertEqual(bs.parse_oracle("oracle: partial-commit failed", "FuzzX"), "partial-commit")
        self.assertEqual(bs.parse_budget("nothing"), {})


class TestDiskGuard(Tmp):
    def test_refuses_with_less_than_3_gib(self):
        with self.assertRaises(bs.BuildError):
            bs.disk_guard([self.d], free_fn=lambda p: 3 * 1024 ** 3 - 1)
        bs.disk_guard([self.d], free_fn=lambda p: 3 * 1024 ** 3)   # exactly 3 GiB is allowed

    def test_main_replay_refuses_before_any_work(self):
        inv = os.path.join(self.d, "inv.tsv")
        write(inv, "KFZ-TEST-1\t2026-11-04\tkeyorix\tfirst-party\t-\tcrashers/x\n")
        real = bs.free_bytes
        bs.free_bytes = lambda p: 1024
        try:
            rc = bs.main(["replay", "--inventory", inv, "--private-root", self.d, "--record", "KFZ-TEST-1",
                          "--meta", os.path.join(self.d, "m.jsonl"), "--workdir", os.path.join(self.d, "w"),
                          "--gocache", os.path.join(self.d, "g")])
        finally:
            bs.free_bytes = real
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(os.path.join(self.d, "m.jsonl")))


class TestStoredInputAndPackage(Tmp):
    def test_truncated_path_resolves_and_package_underscores(self):
        store = os.path.join(self.d, "store")
        write(os.path.join(store, "crashers/keyorix/github.com_keyorixhq_keyorix_scripts_fuzzing_config_space/FuzzA/in1"), "x")
        full, note = bs.resolve_stored_input(
            store, "crashers/keyorix/github.com_keyorixhq_keyorix_scripts_fuzzing_config_space/FuzzA", "FuzzA")
        self.assertTrue(full.endswith("FuzzA/in1"))
        cut, _ = bs.resolve_stored_input(store, "crashers/keyorix/github.com_keyorixhq_keyorix_scripts_fuzzing_con", "FuzzA")
        self.assertEqual(cut, full)
        self.assertEqual(bs.resolve_stored_input(store, "none kept: the reproducer is a seed", None)[0], None)
        wt = os.path.join(self.d, "wt")
        os.makedirs(os.path.join(wt, "scripts/fuzzing/config_space"))
        self.assertEqual(bs.package_dir(wt, "keyorix",
                         "crashers/keyorix/github.com_keyorixhq_keyorix_scripts_fuzzing_config_space/FuzzA"),
                         "scripts/fuzzing/config_space")
        self.assertIsNone(bs.package_dir(wt, "keyorix", "crashers/keyorix/github.com_keyorixhq_keyorix_nope/FuzzA"))


class TestClassify(unittest.TestCase):
    def test_statuses(self):
        self.assertEqual(bs.classify_run(1, "--- FAIL: FuzzX/h (0.0s)\nFAIL\n", False), "ok")
        self.assertEqual(bs.classify_run(1, "panic: boom\n", False), "ok")
        self.assertEqual(bs.classify_run(0, "ok  pkg 0.01s\n", False), "no-repro")
        self.assertEqual(bs.classify_run(0, "testing: warning: no tests to run\n", False), "no-repro")
        self.assertEqual(bs.classify_run(1, "x.go:1:1: undefined: foo\nFAIL pkg [build failed]\n", False), "build-fail")
        self.assertEqual(bs.classify_run(-9, "", True), "timeout")


class TestAssemble(Tmp):
    def _labels(self):
        p = os.path.join(self.d, "labels.tsv")
        write(p, "id\tverdict\tcause\tlabel_source\tweak\tnote\n"
                 "KFZ-TEST-1\tfalse-positive\tO-SPEC\thuman-review\tfalse\tinvented reading\n"
                 "KFZ-TEST-2\thandled-elsewhere\tUNK\treplay\ttrue\tinvented reading\n"
                 "KFZ-TEST-3\tfalse-positive\tB-CAL\thuman-review\tfalse\tinvented reading\n")
        return p

    def _meta(self, log1="--- FAIL: FuzzA/h\n    a_test.go:3: O2/diff: alloc_bytes=10 ceiling_bytes=5\n"):
        p = os.path.join(self.d, "meta.jsonl")
        base = {"created": "2026-11-04", "commit": "abc1234def", "function": "FuzzA", "input_hash": HASH}
        bs.append_meta(p, dict(base, id="KFZ-TEST-1", status="ok", commit_basis="exact", log_scrubbed=log1))
        bs.append_meta(p, dict(base, id="KFZ-TEST-2", status="no-repro", commit_basis="approx", log_scrubbed=""))
        bs.append_meta(p, dict(base, id="KFZ-TEST-3", status="ok", commit_basis="approx",
                               log_scrubbed="--- FAIL: FuzzA/h\n    x: this was a false positive\n"))
        return p

    def test_assemble_validates_and_keeps_basis_out_of_case(self):
        labels = self._labels()
        meta = self._meta()
        # record 3's log names the verdict: the leak scan must stop assemble (red), nothing written
        out = os.path.join(self.d, "out.jsonl")
        with self.assertRaises(bs.BuildError):
            bs.assemble(meta, labels, out)
        self.assertFalse(os.path.exists(out))
        # drop record 3's leak (green)
        bs.append_meta(meta, {"id": "KFZ-TEST-3", "created": "2026-11-04", "commit": "abc1234def",
                              "function": "FuzzA", "input_hash": HASH, "status": "ok", "commit_basis": "approx",
                              "log_scrubbed": "--- FAIL: FuzzA/h\n    x: oracle mismatch\n"})
        cases, skipped = bs.assemble(meta, labels, out)
        self.assertEqual((len(cases), skipped), (3, []))
        r = subprocess.run([sys.executable, os.path.join(EVAL, "triage_gt.py"), "validate", out, "--no-synthetic"],
                           capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "OK 3 cases", r.stdout)
        by = {c["id"]: c for c in cases}
        self.assertEqual(by["KFZ-TEST-1"]["snapshot"]["oracle"], "O2/diff")
        self.assertEqual(by["KFZ-TEST-1"]["snapshot"]["budget"], {"alloc_bytes": 10, "ceiling_bytes": 5})
        self.assertEqual(by["KFZ-TEST-2"]["snapshot"]["log_excerpt"], bs.PLACEHOLDER)
        self.assertEqual(by["KFZ-TEST-2"]["snapshot"]["oracle"], "FuzzA")
        self.assertTrue(by["KFZ-TEST-2"]["labels"]["weak"])
        self.assertIsNone(by["KFZ-TEST-2"]["labels"].get("commit_basis"))
        with open(out) as f:
            raw = f.read()
        self.assertNotIn("commit_basis", raw)
        self.assertNotIn("approx", raw)

    def test_missing_record_fails_unless_allowed(self):
        labels = self._labels()
        meta = os.path.join(self.d, "meta.jsonl")
        bs.append_meta(meta, {"id": "KFZ-TEST-1", "created": "2026-11-04", "commit": "abc1234", "function": "FuzzA",
                              "input_hash": HASH, "status": "ok", "log_scrubbed": ""})
        out = os.path.join(self.d, "out.jsonl")
        with self.assertRaises(bs.BuildError):
            bs.assemble(meta, labels, out)
        cases, skipped = bs.assemble(meta, labels, out, allow_missing=True)
        self.assertEqual((len(cases), skipped), (1, ["KFZ-TEST-2", "KFZ-TEST-3"]))

    def test_shipped_labels_file_is_well_formed(self):
        rows = bs.read_tsv(os.path.join(EVAL, "gt_labels_v1.tsv"))
        self.assertEqual(len(rows), 65)
        self.assertEqual(sum(r["weak"] == "true" for r in rows), 15)
        for r in rows:
            self.assertIn(r["verdict"], ("false-positive", "handled-elsewhere"))
            self.assertIn(r["cause"], gt.CAUSES)
            self.assertIn(r["label_source"], gt.LABEL_SOURCES)
            if r["cause"] == "FIX":
                self.assertEqual(r["label_source"], "fix-commit")


class TestReplayEndToEnd(Tmp):
    """Real git worktree, a fake `go` on PATH (no Go toolchain, no fuzz target is run)."""

    def _setup(self, go_script):
        self.repo = os.path.join(self.d, "keyorix")
        os.makedirs(self.repo)
        sh(self.repo, "git", "init", "-q", "-b", "main")
        write(os.path.join(self.repo, "internal/connect/a.go"), "package connect\n")
        sh(self.repo, "git", "add", ".")
        d = "2026-11-04T10:00:00+0000"
        sh(self.repo, "git", "commit", "-q", "-m", "c1", env={"GIT_AUTHOR_DATE": d, "GIT_COMMITTER_DATE": d})
        sh(self.repo, "git", "update-ref", "refs/remotes/origin/main", "HEAD")
        self.store = os.path.join(self.d, "store")
        self.secret = "SECRETBYTES-0123"
        write(os.path.join(self.store, "crashers/keyorix/github.com_keyorixhq_keyorix_internal_connect/FuzzA/in1"),
              self.secret)
        self.bin = os.path.join(self.d, "bin")
        write(os.path.join(self.bin, "go"), go_script)
        os.chmod(os.path.join(self.bin, "go"), 0o755)
        self.inv = os.path.join(self.d, "inv.tsv")
        write(self.inv, "KFZ-TEST-1\t2026-11-04\tkeyorix\tfirst-party\t-\t"
                        "crashers/keyorix/github.com_keyorixhq_keyorix_internal_connect/FuzzA\n")
        self.meta = os.path.join(self.d, "m.jsonl")
        self.old_path = os.environ["PATH"]
        os.environ["PATH"] = self.bin + os.pathsep + self.old_path
        self.addCleanup(os.environ.__setitem__, "PATH", self.old_path)
        real = bs.free_bytes
        bs.free_bytes = lambda p: 10 * 1024 ** 3
        self.addCleanup(setattr, bs, "free_bytes", real)

    def _run(self):
        work = os.path.join(self.d, "w")
        rc = bs.main(["replay", "--inventory", self.inv, "--private-root", self.store, "--repo", "keyorix=" + self.repo,
                      "--functions", os.path.join(self.d, "none.tsv"), "--record", "KFZ-TEST-1", "--meta", self.meta,
                      "--workdir", work, "--gocache", os.path.join(self.d, "g")])
        self.assertEqual(rc, 0)
        self.assertEqual(os.listdir(work), [])                       # worktree dir removed
        self.assertNotIn("KFZ-TEST-1", sh(self.repo, "git", "worktree", "list"))
        self.assertEqual(sh(self.repo, "git", "worktree", "list").count("\n"), 0)
        self.assertEqual(os.listdir(os.path.join(self.d, "g")), [])  # build cache removed
        with open(self.meta) as f:
            raw = f.read()
        self.assertNotIn(self.secret, raw)                           # input bytes never stored
        return json.loads(raw.splitlines()[-1])

    def test_failure_reproduced(self):
        self._setup("#!/bin/sh\ntest -f internal/connect/testdata/fuzz/FuzzA/* || exit 9\n"
                    "echo '--- FAIL: FuzzA/x (0.00s)'; echo '    a_test.go:9: O1/size: alloc_bytes=9 ceiling_bytes=4'; "
                    "echo 'FAIL'; exit 1\n")
        m = self._run()
        self.assertEqual((m["status"], m["commit_basis"], m["function"], m["package"]),
                         ("ok", "approx", "FuzzA", "internal/connect"))
        self.assertTrue(m["input_hash"].startswith("sha256:"))
        self.assertIn("O1/size", m["log_scrubbed"])

    def test_passes_is_no_repro_with_empty_log(self):
        self._setup("#!/bin/sh\necho 'ok  pkg 0.01s'; exit 0\n")
        m = self._run()
        self.assertEqual((m["status"], m["log_scrubbed"]), ("no-repro", ""))


if __name__ == "__main__":
    unittest.main()
