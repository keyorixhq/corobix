import json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def run(idx, *args):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(idx, f); f.close()
    return subprocess.run([sys.executable, os.path.join(HERE, "budget.py"), "--index", f.name, *args],
                          capture_output=True, text=True, check=True).stdout


def tgt(w, k="network-reachable", d="not-linked"):
    return {"weight": w, "keyorix": {"class": k}, "dashdiag": {"class": d}}


class BudgetTest(unittest.TestCase):
    def test_split_follows_weights_and_total(self):
        out = run({"targets": {"a:FuzzA": tgt(4), "b:FuzzB": tgt(1, "linked-not-reachable")}}, "--total", "5h", "--floor", "1m")
        self.assertIn("| a:FuzzA | 4 |", out)
        self.assertIn("4h |", out)   # 4/5 of 5h
        self.assertIn("1h |", out)
        self.assertIn("--fuzztime 4h", out)

    def test_only_and_floor_and_regex_is_ere_safe(self):
        idx = {"targets": {"../x-libs:FuzzX": tgt(0.25), "y:FuzzY": tgt(4)}}
        out = run(idx, "--total", "1h", "--floor", "10m", "--only", "x-libs")
        self.assertIn("'^(\\.\\./x-libs:FuzzX)$'", out)
        self.assertNotIn("y:FuzzY", out)
        out = run(idx, "--total", "1h", "--floor", "10m")
        self.assertIn("| ../x-libs:FuzzX | 0.25 | network-reachable | not-linked | 10m |", out)


if __name__ == "__main__":
    unittest.main()
