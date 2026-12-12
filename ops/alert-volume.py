#!/usr/bin/env python3
"""alert-volume.py: count alerts per day by class. Read only, standard library only. Does not guess.

The first step of the lifecycle design (docs/design/2026-12-10-finding-lifecycle-and-attention.md, section 5).

Input: the alert decision log written by registry/fz_alerts.py (--log FILE; TSV: ts, class, target, sent|suppressed).
Nothing else in this repo records alerts: ntfy posts (ops/fz-unverified-orch.sh notify, ops/fz-progress-orch.sh notify,
registry/fz_intake.notify) are fire-and-forget, so history before the log existed cannot be counted from this repo.
When no log is given or readable the script says so and exits 2; it prints no number.

usage: alert-volume.py LOGFILE [LOGFILE ...]
"""
import collections, os, sys


def count(paths):
    sent, supp, bad = collections.Counter(), collections.Counter(), 0
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as f:
            for ln in f:
                f_ = ln.rstrip("\n").split("\t")
                if len(f_) != 4 or f_[3] not in ("sent", "suppressed") or len(f_[0]) < 10:
                    bad += 1
                    continue
                (sent if f_[3] == "sent" else supp)[(f_[0][:10], f_[1])] += 1
    return sent, supp, bad


def main(argv):
    paths = [a for a in argv if not a.startswith("-")]
    if not paths:
        print("alert-volume: input missing: no alert decision log given. Nothing in this repo records alerts "
              "(ntfy posts are not stored); the log comes from registry/fz_alerts.py --log FILE once it is wired in.")
        return 2
    miss = [p for p in paths if not os.path.isfile(p)]
    if miss:
        print("alert-volume: input missing: %s" % ", ".join(miss))
        return 2
    sent, supp, bad = count(paths)
    keys = sorted(set(sent) | set(supp))
    if not keys:
        print("alert-volume: the log has no valid lines (%d malformed)" % bad)
        return 2
    print("day\tclass\tsent\tsuppressed")
    for day, cls in keys:
        print("%s\t%s\t%d\t%d" % (day, cls, sent[(day, cls)], supp[(day, cls)]))
    days = {k[0] for k in keys}
    print("# %d day(s), %d sent, %d suppressed, %d malformed line(s) skipped" % (len(days), sum(sent.values()), sum(supp.values()), bad))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
