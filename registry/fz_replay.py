"""fz.py replay-inputs: re-run the candidate / unattributed crasher inputs (index/inputs.json) on current main.

The replay itself runs on fz-runner (ops/fz-inputs-orch.sh ships the inputs and calls crasher-replay.sh); this module decides
what to replay (--list) and what the verdicts mean (--results FILE). A replay never changes a record and never confirms a row:
confirming needs the same signature, a human or a reviewed session does that. What it does is raise events:
  ALERT  an input of a candidate record that is fixed / false-positive / handled FAILS on current main: a new form of a closed defect
  NEW    an input with no candidate record fails on current main
  FLAKY  some runs failed
Only paths, hashes and verdicts are stored, never input bytes.
"""
import re
import sys

REPLAY_PROJECTS = ("keyorix", "dashdiag")   # the projects the runner keeps a main tree for
CLOSED_DISPOSITIONS = ("false-positive", "handled-elsewhere", "not-reportable", "duplicate", "withdrawn")
KEEP = 4   # replay verdicts kept per row


def targets(iidx):
    """-> [(rel, project, fn, hash)] for rows still open (candidate / unattributed) of a project the runner can replay."""
    out = []
    for rel, row in sorted(iidx.items()):
        if row.get("status") not in ("candidate", "unattributed"):
            continue
        parts = rel.split("/")
        if len(parts) < 5 or parts[1] not in REPLAY_PROJECTS or not re.match(r"^Fuzz\w*$", parts[-2]):
            continue
        out.append((rel, parts[1], parts[-2], parts[-1]))
    return out


def parse(text):
    """Lines '<fn> <hash>\\t<VERDICT>\\t<fails/runs>\\t<pkg>\\t<skips>\\t<first failure>' -> {(fn, hash): verdict}."""
    res = {}
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) >= 2 and " " in f[0] and f[1] in ("FAIL", "FLAKY", "PASS", "SKIP", "NO_TARGET", "NOT_GOFUZZ", "ERROR"):
            fn, h = f[0].split(" ", 1)
            res[(fn, h)] = f[1]
    return res


def closed(rec):
    return bool(rec) and (bool((rec.get("dates") or {}).get("fixed")) or rec.get("disposition") in CLOSED_DISPOSITIONS)


def apply(iidx, recs, results, main_ref, today):
    """Record each verdict on its row (last KEEP kept) and return the events [(KIND, rel, detail)]."""
    byid = {r["id"]: r for r in recs}
    events = []
    for rel, project, fn, h in targets(iidx):
        v = results.get((fn, h))
        if v is None:
            continue
        row = iidx[rel]
        row["replays"] = (row.get("replays") or [])[-(KEEP - 1):] + [{"date": today, "main": main_ref, "verdict": v}]
        cands = row.get("candidates") or []
        if v == "FAIL":
            hit = [c for c in cands if closed(byid.get(c))]
            if hit:
                events.append(("ALERT", rel, "fails on main; candidate %s is closed" % ", ".join(hit)))
            elif not cands:
                events.append(("NEW", rel, "fails on main; no candidate record"))
            else:
                events.append(("OPEN", rel, "fails on main; candidate %s" % ", ".join(cands)))
        elif v == "FLAKY":
            events.append(("FLAKY", rel, "some runs failed"))
    return events


def run(fz, a):
    iidx = fz.read_index("inputs.json")
    if a.list:
        for rel, project, fn, h in targets(iidx):
            print("%s\t%s\t%s\t%s" % (project, fn, h, rel))
        return 0
    if not a.results:
        print("replay-inputs needs --list or --results FILE", file=sys.stderr)
        return 64
    import datetime
    res = parse(open(a.results).read())
    events = apply(iidx, fz.load(), res, a.main or "unknown", datetime.date.today().isoformat())
    print("mode: %s; %d verdict(s) for %d open row(s)" % ("apply" if a.apply else "dry-run", len(res), len(targets(iidx))))
    for kind, rel, detail in events:
        print("%-5s %s: %s" % (kind, rel, detail))
    if a.apply:
        fz.write_index("inputs.json", iidx)
    return 2 if any(k == "ALERT" for k, _, _ in events) else 0
