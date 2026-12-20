#!/usr/bin/env python3
"""Replay the objectives a gosentry run saved and add the verdict to the run's result JSON.

gosentry's engine log carries no failure text, so `crash_expected_class` cannot be judged from it. This step finds the
objective files written during the run (LibAFL layout: <cache>/libafl/tree-*/<Target>/crashes/<id>, plus dot-files
for metadata that are skipped), replays each one with the Rust runner (`golibafl run --input <file>`), and checks the
replay output against the candidate's EXPECT_RE.

Privacy: the replay output may contain input-derived text, so it stays in the run directory (replay-<sha16>.out).
The JSON gets only sha256, size, relative path, exit code and the failure site (file:line); never bytes or messages.

Adds to the result JSON:
  gosentry_replay            {runner, files_found, replayed, crashed, expected_class, entries[]}
  crash_expected_class_replay  true if at least one saved objective replays into the expected class
The original `crash_expected_class` is left as it was.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

SITE_RE = re.compile(r"([A-Za-z0-9_]+_test\.go:[0-9]+)")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_objectives(cache, target, since):
    root = os.path.join(cache, "libafl")
    found = []
    if not os.path.isdir(root):
        return found
    for tree in sorted(os.listdir(root)):
        cdir = os.path.join(root, tree, target, "crashes")
        if not os.path.isdir(cdir):
            continue
        for name in sorted(os.listdir(cdir)):
            if name.startswith("."):
                continue
            p = os.path.join(cdir, name)
            if os.path.isfile(p) and os.path.getmtime(p) >= since:
                found.append(p)
    found.sort(key=os.path.getmtime)
    return found


def replay_one(runner, path, timeout, attempts, out_path):
    crashed_attempts, rcs, text = 0, [], ""
    for _ in range(attempts):
        try:
            p = subprocess.run([runner, "run", "--input", path], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=timeout)
            rc, out = p.returncode, p.stdout.decode("utf8", "replace")
        except subprocess.TimeoutExpired as e:
            rc, out = 124, (e.stdout or b"").decode("utf8", "replace")
        rcs.append(rc)
        if rc != 0:
            crashed_attempts += 1
            text = out  # keep the output of a failing attempt
        elif not text:
            text = out
    with open(out_path, "w") as f:
        f.write(text)
    return rcs, crashed_attempts, text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True)
    ap.add_argument("--cache", required=True, help="$GOCACHE/fuzz/<import path>")
    ap.add_argument("--target", required=True)
    ap.add_argument("--since-file", required=True, help="objectives older than this file's mtime are ignored")
    ap.add_argument("--runner", default="")
    ap.add_argument("--expect-re", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--attempts", type=int, default=2)
    ap.add_argument("--max", type=int, default=20)
    a = ap.parse_args()

    with open(a.json) as f:
        result = json.load(f)
    since = os.path.getmtime(a.since_file)
    files = find_objectives(a.cache, a.target, since)
    info = {"runner": os.path.basename(a.runner) if a.runner else None, "files_found": len(files),
            "replayed": 0, "crashed": 0, "expected_class": 0, "attempts_per_input": a.attempts, "entries": []}
    if not files:
        info["status"] = "no saved objectives"
    elif not a.runner or not os.access(a.runner, os.X_OK):
        info["status"] = "skipped: runner not found (set GOSENTRY_RUNNER)"
    else:
        info["status"] = "replayed"
        for p in files[: a.max]:
            digest = sha256_file(p)
            out_path = os.path.join(a.out_dir, "replay-%s.out" % digest[:16])
            rcs, crashed_attempts, text = replay_one(a.runner, p, a.timeout, a.attempts, out_path)
            crashed = crashed_attempts > 0
            expected = bool(crashed and re.search(a.expect_re, text))
            site = SITE_RE.search(text) if crashed else None
            info["replayed"] += 1
            info["crashed"] += int(crashed)
            info["expected_class"] += int(expected)
            info["entries"].append({
                "sha256": digest, "bytes": os.path.getsize(p),
                "path": os.path.relpath(p, a.cache), "exit_codes": rcs,
                "crashed": crashed, "expected_class": expected,
                "site": site.group(1) if site else None,
            })
        if len(files) > a.max:
            info["status"] = "replayed first %d of %d" % (a.max, len(files))
    result["gosentry_replay"] = info
    result["crash_expected_class_replay"] = info["expected_class"] > 0
    with open(a.json, "w") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    print(json.dumps({k: info[k] for k in ("status", "files_found", "replayed", "crashed", "expected_class")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
