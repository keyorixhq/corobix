#!/usr/bin/env python3
"""budget.py: split a total fuzz-time budget over run-wave.sh targets by reachability weight.

  budget.py --total 6h [--only REGEX] [--floor 3m] [--jobs 3] [--index registry/index/reachability.json]

Prints a per-target table and the run-wave.sh commands to run it (one per distinct fuzztime,
since run-wave.sh takes a single --fuzztime per invocation; it is not edited). Weights come from
reachability.json (network 4, file/cli 2, linked-not-reachable 1, not-linked 0.25; max over
consumers). "Total" is the sum of per-target fuzz time (CPU-ish budget); wall time is about
total / jobs, where jobs is what run-wave.sh prints in its sizing line.
"""
import argparse, json, os, re, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def parse_dur(s):
    m = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", s)
    if not m or not any(m.groups()):
        sys.exit(f"bad duration {s!r} (use e.g. 6h, 90m, 1h30m)")
    h, mi, se = (int(x or 0) for x in m.groups())
    return h * 3600 + mi * 60 + se


def fmt(sec):
    sec = int(round(sec / 60.0)) * 60
    h, m = divmod(sec // 60, 60)
    return (f"{h}h" if h else "") + (f"{m}m" if m or not h else "")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--index", default=os.path.join(REPO, "registry", "index", "reachability.json"))
    ap.add_argument("--total", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--floor", default="3m", help="minimum fuzz time per selected target")
    ap.add_argument("--jobs", type=int, default=0, help="targets run at once, for the wall-time estimate")
    a = ap.parse_args()

    idx = json.load(open(a.index))
    total, floor = parse_dur(a.total), parse_dur(a.floor)
    sel = {t: v for t, v in idx["targets"].items() if not a.only or re.search(a.only, t)}
    if not sel:
        sys.exit("--only matched no target")
    # Floor first, then split the rest by weight; targets below floor are lifted to it.
    wsum = sum(v["weight"] for v in sel.values())
    alloc = {t: max(floor, total * v["weight"] / wsum) for t, v in sel.items()}
    over = sum(alloc.values()) - total
    if over > 0:  # lifting to the floor cost time; take it back from targets above the floor, proportionally
        rich = {t: s for t, s in alloc.items() if s > floor}
        rsum = sum(s - floor for s in rich.values())
        for t, s in rich.items():
            alloc[t] = max(floor, s - over * (s - floor) / rsum) if rsum else s
    rows = sorted(sel.items(), key=lambda kv: -alloc[kv[0]])
    print("| target | weight | keyorix | dashdiag | fuzztime |")
    print("|---|---|---|---|---|")
    tiers = {}
    for t, v in rows:
        ft = fmt(alloc[t])
        tiers.setdefault(ft, []).append(t)
        print(f"| {t} | {v['weight']:g} | {v['keyorix'].get('refined', v['keyorix'])['class']} | {v['dashdiag'].get('refined', v['dashdiag'])['class']} | {ft} |")
    got = sum(parse_dur(f) * len(ts) for f, ts in tiers.items())
    print(f"\nrequested {fmt(total)}, allocated {fmt(got)} over {len(sel)} targets (rounded to minutes)")
    if a.jobs:
        print(f"estimated wall time at {a.jobs} jobs: {fmt(got / a.jobs)}")
    print("\nRun (from harnesses/upstream-wave1, one command per fuzztime tier):")
    for f, ts in sorted(tiers.items(), key=lambda kv: -parse_dur(kv[0])):
        rx = "^(" + "|".join(re.sub(r"([.+*?()\[\]{}|^$\\])", r"\\\1", t) for t in ts) + ")$"  # ERE-escape, hyphens left alone
        print(f"./run-wave.sh --only '{rx}' --fuzztime {f} --rounds 1")


if __name__ == "__main__":
    main()
