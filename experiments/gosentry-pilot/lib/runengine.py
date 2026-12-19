#!/usr/bin/env python3
"""Run one fuzz engine command, timestamp its log, and write the result JSON.

Used only by rediscover.sh. Standard library only. The engine's output is kept
verbatim in <log>; <log>.ts carries the same lines prefixed with seconds since the
process was spawned. Crash bytes are never printed: the JSON holds a hash of the
failing-input file and a fingerprint of the failing assertion's source location.
"""
import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

PROGRESS_RE = re.compile(r"fuzz: elapsed: (\d+)s, execs: (\d+) \(")
SITE_RE = re.compile(r"^\s+([A-Za-z0-9_./-]+_test\.go:\d+):", re.M)
FAILPATH_RE = re.compile(r"Failing input written to (\S+)")
SEED_FAIL_RE = re.compile(r"failure while testing seed corpus|--- FAIL: \S+/(seed#\d+|[0-9a-f]{16})\b")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def list_files(root):
    out = set()
    if not os.path.isdir(root):
        return out
    for d, _, files in os.walk(root):
        for name in files:
            out.add(os.path.join(d, name))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--json", required=True)
    ap.add_argument("--wall-limit", type=float, required=True, help="hard kill after this many seconds")
    ap.add_argument("--start-re", required=True)
    ap.add_argument("--crash-re", required=True)
    ap.add_argument("--expect-re", required=True)
    ap.add_argument("--corpus-dir", required=True, help="testdata/fuzz/<Target> inside the tree copy")
    ap.add_argument("--kv", action="append", default=[], help="key=value field copied into the result (ints and true/false are typed)")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    meta = {}
    for item in a.kv:
        k, _, v = item.partition("=")
        meta[k] = int(v) if v.isdigit() else {"true": True, "false": False}.get(v, v)
    start_re, crash_re = re.compile(a.start_re, re.M), re.compile(a.crash_re, re.M)

    before = list_files(a.corpus_dir)
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd, cwd=a.cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        start_new_session=True, text=True, errors="replace", bufsize=1,
    )
    state = {"t_start": None, "t_crash": None, "execs": None, "elapsed": None, "timed_out": False}
    lines = []

    def pump():
        with open(a.log, "w") as raw, open(a.log + ".ts", "w") as ts:
            for line in proc.stdout:
                now = time.monotonic() - t0
                raw.write(line)
                raw.flush()
                ts.write("%9.3f %s" % (now, line))
                ts.flush()
                lines.append(line)
                if state["t_start"] is None and start_re.search(line):
                    state["t_start"] = now
                if state["t_crash"] is None:
                    m = PROGRESS_RE.search(line)
                    if m:
                        state["elapsed"], state["execs"] = int(m.group(1)), int(m.group(2))
                    if crash_re.search(line):
                        state["t_crash"] = now

    th = threading.Thread(target=pump, daemon=True)
    th.start()
    try:
        rc = proc.wait(timeout=a.wall_limit)
    except subprocess.TimeoutExpired:
        state["timed_out"] = True
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            rc = proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            rc = proc.wait()
    th.join(timeout=10)
    wall = time.monotonic() - t0

    text = "".join(lines)
    seed_failure = bool(SEED_FAIL_RE.search(text))
    found = state["t_crash"] is not None and not seed_failure
    if state["t_start"] is not None:
        basis, origin = "engine-log-start", state["t_start"]
    else:
        basis, origin = "process-start", 0.0
    secs = round(state["t_crash"] - origin, 3) if found else None

    new_files = sorted(list_files(a.corpus_dir) - before)
    fp_path = FAILPATH_RE.search(text)
    crash_file = None
    if fp_path:
        cand = fp_path.group(1)
        cand = cand if os.path.isabs(cand) else os.path.join(a.cwd, cand)
        if os.path.isfile(cand):
            crash_file = cand
    if crash_file is None and new_files:
        crash_file = new_files[0]
    site = SITE_RE.search(text)
    result = dict(meta)
    result.update({
        "found": found,
        "seconds_to_first_crash": secs,
        "time_basis": basis,
        "execs": state["execs"],
        "execs_basis": "last 'fuzz: elapsed' progress line before the crash line (native format); null if the engine prints none",
        "crash_expected_class": bool(found and re.search(a.expect_re, text)),
        "crash_site": site.group(1) if (found and site) else None,
        "crash_fingerprint": hashlib.sha256(site.group(1).encode()).hexdigest() if (found and site) else None,
        "crash_input_sha256": sha256_file(crash_file) if (found and crash_file) else None,
        "crash_input_path": os.path.relpath(crash_file, a.cwd) if (found and crash_file) else None,
        "invalid_start_seed_failure": seed_failure,
        "engine_exit_code": rc,
        "timed_out_hard_limit": state["timed_out"],
        "wall_seconds": round(wall, 3),
        "engine_start_marker_seen": state["t_start"] is not None,
        "log": a.log,
    })
    with open(a.json, "w") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    print(json.dumps({k: result[k] for k in ("candidate", "engine", "seed", "found", "seconds_to_first_crash")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
