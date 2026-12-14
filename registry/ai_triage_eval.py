#!/usr/bin/env python3
"""Counts for docs/triage/2026-12-10-intake-triage-evaluation.md.

Read-only and offline: the 18 comparison rows are embedded below (one reviewer
reading per row, taken from the intake PRs, registry records and
docs/triage/2026-12-10-false-positives-review.md). No registry file is read or
written and no input bytes appear anywhere. Run: python3 registry/ai_triage_eval.py
"""
import sys
from collections import Counter

# pr, kfz, verdict, human outcome class, rel, support, confidence, review cause, leak, source
#   rel: agree | lean-right | lean-wrong | disagree
#        (lean-*: verdict was needs-human; the lean in its text is compared with the outcome)
#   support: observed = a reproducer run was executed and its output is the basis of the class;
#            inferred = no run happened (not staged, wrong module) or the text says so
#   leak: the registry record with the answer was already in the corpus/ the model could read
#   source: record = merged registry record; fix-session = automated replay session (FZI/FZT),
#           owner = owner closed or acted; human-triage = registry triage before the bot ran
ROWS = [
    (258, "KFZ-2026-206", "duplicate+fixed", "real first-party bug, fixed (keyorix#5116)", "agree", "observed", "medium", "-", True, "human-triage"),
    (266, "KFZ-2026-195", "duplicate", "duplicate, upstream bug fixed upstream", "agree", "observed", "high", "-", True, "human-triage"),
    (272, "KFZ-2026-213", "false-positive-generator", "false positive, generator", "agree", "observed", "high", "H-GEN", True, "record"),
    (276, "KFZ-2026-214", "false-positive-oracle", "real upstream bug, known upstream (x#1020)", "disagree", "observed", "medium", "-", False, "owner"),
    (288, "KFZ-2026-201", "duplicate", "false positive, oracle gap (second site)", "agree", "observed", "medium-high", "O-GAP", False, "fix-session"),
    (291, "KFZ-2026-158", "false-positive-oracle", "false positive, oracle too strict", "agree", "observed", "medium", "O-SPEC", False, "fix-session"),
    (296, "KFZ-2026-217", "needs-human", "false positive, oracle compares names byte-exact", "lean-right", "observed", "low", "O-SPEC", False, "record"),
    (299, "KFZ-2026-215", "false-positive-oracle", "false positive, oracle asymmetry", "agree", "observed", "medium-high", "O-SPEC", False, "fix-session"),
    (301, "KFZ-2026-218", "false-positive-oracle", "false positive, CR/LF is JSON whitespace", "agree", "observed", "high", "O-SPEC", False, "fix-session"),
    (305, "KFZ-2026-216", "false-positive-oracle", "false positive, budget slope", "agree", "observed", "medium", "B-CAL", False, "fix-session"),
    (315, "KFZ-2026-226", "false-positive-oracle", "false positive, allocation budget counts harness", "agree", "inferred", "medium", "B-CAL", False, "fix-session"),
    (323, "KFZ-2026-231", "needs-human", "false positive, Postgres serial in snapshot", "lean-wrong", "observed", "low", "O-SYS", False, "fix-session"),
    (326, "KFZ-2026-230", "false-positive-oracle", "false positive, missing by-design tuple", "agree", "observed", "medium", "O-SYS", False, "fix-session"),
    (330, "-", "needs-human", "real upstream bug, fixed on master, unreleased", "lean-right", "inferred", "medium-low", "-", False, "fix-session"),
    (332, "-", "false-positive-generator", "false positive, generator (owner closed)", "agree", "inferred", "medium", "-", False, "owner"),
    (340, "-", "live-bug", "real upstream bug, reported privately", "agree", "inferred", "medium", "-", False, "owner"),
    (347, "-", "false-positive-oracle", "false positive, oracle gap", "agree", "observed", "high", "-", False, "fix-session"),
    (353, "-", "false-positive-oracle", "false positive, oracle gap", "agree", "observed", "high", "-", False, "fix-session"),
]


def log(msg):
    print("ai_triage_eval: " + msg, file=sys.stderr)


def line(label, rows):
    c = Counter(r[4] for r in rows)
    n = len(rows)
    strict = c["agree"]
    lenient = c["agree"] + c["lean-right"]
    return "%-34s n=%-2d agree=%-2d lean-right=%d lean-wrong=%d disagree=%d  (strict %d/%d, with correct lean %d/%d)" % (
        label, n, c["agree"], c["lean-right"], c["lean-wrong"], c["disagree"], strict, n, lenient, n)


def main():
    log("start: %d rows embedded, nothing read or written" % len(ROWS))
    print(line("all", ROWS))
    print(line("support=observed", [r for r in ROWS if r[5] == "observed"]))
    print(line("support=inferred", [r for r in ROWS if r[5] == "inferred"]))
    print(line("without leaked cases (258,266,272)", [r for r in ROWS if not r[8]]))
    for conf in ("high", "medium-high", "medium", "medium-low", "low"):
        sub = [r for r in ROWS if r[6] == conf]
        if sub:
            print(line("confidence=" + conf, sub))
    for src in ("human-triage", "record", "owner", "fix-session"):
        sub = [r for r in ROWS if r[9] == src]
        print(line("outcome source=" + src, sub))
    print(line("in the 65-record review", [r for r in ROWS if r[7] != "-" and r[1] != "-"]))
    log("done")


if __name__ == "__main__":
    main()
