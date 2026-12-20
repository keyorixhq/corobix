#!/usr/bin/env python3
"""summarize.py <results-dir> [--json]

Table of seconds-to-first-crash per (candidate, engine): median, min, max over the
runs that found it, plus the not-found count. Standard library only.
"""
import glob
import json
import os
import statistics
import sys


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    runs = []
    for p in sorted(glob.glob(os.path.join(args[0], "*__*.json"))):
        with open(p) as f:
            runs.append(json.load(f))
    if not runs:
        print("no result JSON files in %s" % args[0], file=sys.stderr)
        return 1
    groups = {}
    for r in runs:
        groups.setdefault((r["candidate"], r["engine"]), []).append(r)
    rows = []
    for (cand, eng), rs in sorted(groups.items()):
        times = [r["seconds_to_first_crash"] for r in rs if r["found"]]
        rows.append({
            "candidate": cand, "engine": eng, "runs": len(rs), "found": len(times),
            "not_found": len(rs) - len(times),
            "median": statistics.median(times) if times else None,
            "min": min(times) if times else None, "max": max(times) if times else None,
            "budget": rs[0]["budget_seconds"],
            "invalid_starts": sum(1 for r in rs if r.get("invalid_start_seed_failure")),
            "unexpected_class": sum(1 for r in rs if r["found"] and not (r.get("crash_expected_class") or r.get("crash_expected_class_replay"))),
        })
    if "--json" in sys.argv:
        json.dump(rows, sys.stdout, indent=2)
        print()
        return 0

    def fmt(v):
        return "-" if v is None else ("%.1f" % v)

    print("seconds to first crash (engine log); budget per run %ss; median/min/max over runs that found it" % rows[0]["budget"])
    print("%-22s %-9s %5s %6s %10s %8s %8s %9s" % ("candidate", "engine", "runs", "found", "median", "min", "max", "not-found"))
    for r in rows:
        extra = ""
        if r["invalid_starts"]:
            extra += "  INVALID-START runs: %d" % r["invalid_starts"]
        if r["unexpected_class"]:
            extra += "  crash of unexpected class: %d" % r["unexpected_class"]
        print("%-22s %-9s %5d %6d %10s %8s %8s %9d%s" % (
            r["candidate"], r["engine"], r["runs"], r["found"], fmt(r["median"]), fmt(r["min"]), fmt(r["max"]), r["not_found"], extra))
    return 0


if __name__ == "__main__":
    sys.exit(main())
