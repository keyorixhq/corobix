"""Pipeline coverage line for the checking jobs: what did the job NOT reach.

Standard library only. Read only. Takes the day as a parameter (no clock), reads the per-day files that
ops/fz-unverified-orch.sh leaves in $FU_WORK/<day>/:
  fns.tsv      function TAB new-inputs TAB taken-this-run         (functions with open entries; taken > 0 = reached)
  results.tsv  key TAB verdict TAB fails/runs TAB sig TAB detail  (verdict: REPRODUCES | NOT-REPRODUCED | ERROR | NO_TARGET)
  cand.tsv     project TAB fn TAB ts TAB sig TAB key TAB b64      (open entries; only ts and fn are read, never the bytes column)
and optionally $FU_WORK/state.tsv.err (key TAB error-streak).

line(...) gives the one digest line; warnings(...) the warnings. A warning is raised when the reached share of
functions with open entries is below 100% on this day AND the previous day (two days in a row), and names the
functions reached on neither day (the blind ones). With more open functions than the per-run cap, the share is
below 100% every day by construction: the blind-function list is then the signal, the share only the trigger.
"""
import datetime as dt, os, re, sys

STUCK_DAYS = 30  # default limit; the lifecycle table has 7 days for protocol targets (fz_lifecycle.json recheck_days)
ERR_STREAK = 3


def _rows(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return [ln.rstrip("\n").split("\t") for ln in f if ln.strip()]
    except OSError:
        return None


def cause(row):
    """Error cause from one results.tsv row (verdict ERROR or NO_TARGET)."""
    v = row[1] if len(row) > 1 else ""
    d = " ".join(row[4:]) if len(row) > 4 else ""
    if v == "NO_TARGET":
        return "no-target"
    if "build failed" in d:
        return "build"
    if re.search(r"rc=([0-9]+,)*124\b", d):
        return "timeout"
    return "other"


def _ts_date(ts):
    m = re.match(r"(\d{4})-?(\d{2})-?(\d{2})", ts or "")
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None
    except ValueError:
        return None


def day_report(workdir, day, stuck_days=STUCK_DAYS):
    """dict for one day, or None when the job left no fns.tsv that day (no data is not 0%)."""
    d = os.path.join(workdir, day.isoformat())
    fns = _rows(os.path.join(d, "fns.tsv"))
    if fns is None:
        return None
    open_fns = sorted({r[0] for r in fns if r})
    reached = sorted({r[0] for r in fns if len(r) > 2 and r[2].isdigit() and int(r[2]) > 0})
    errors = {}
    for r in _rows(os.path.join(d, "results.tsv")) or []:
        if len(r) > 1 and r[1] in ("ERROR", "NO_TARGET"):
            c = cause(r)
            errors[c] = errors.get(c, 0) + 1
    stuck = 0
    for r in _rows(os.path.join(d, "cand.tsv")) or []:
        t = _ts_date(r[2] if len(r) > 2 else "")
        if t and (day - t).days > stuck_days:
            stuck += 1
    streak = sum(1 for r in _rows(os.path.join(workdir, "state.tsv.err")) or []
                 if len(r) > 1 and r[1].isdigit() and int(r[1]) >= ERR_STREAK)
    return {"day": day, "open": open_fns, "reached": reached, "errors": errors, "stuck": stuck, "error_streak": streak}


def share(rep):
    return len(rep["reached"]) / len(rep["open"]) if rep["open"] else 1.0


def line(rep):
    if rep is None:
        return "pipeline coverage: no data for this day (fz-unverified left no fns.tsv)"
    er = ", ".join("%s %d" % kv for kv in sorted(rep["errors"].items())) or "none"
    return ("pipeline coverage fz-unverified %s: reached %d of %d function(s) with open entries (%d%%); errors by cause: %s; "
            "entries older than %d days: %d; inputs in ERROR streak >= %d: %d"
            % (rep["day"], len(rep["reached"]), len(rep["open"]), round(100 * share(rep)), er,
               STUCK_DAYS, rep["stuck"], ERR_STREAK, rep["error_streak"]))


def warnings(workdir, day, stuck_days=STUCK_DAYS):
    today = day_report(workdir, day, stuck_days)
    prev = day_report(workdir, day - dt.timedelta(days=1), stuck_days)
    out = []
    if today is None or prev is None:
        out.append("coverage: cannot judge two days in a row, no data for %s" %
                   " and ".join(str(x) for x, r in ((day, today), (day - dt.timedelta(days=1), prev)) if r is None))
    elif share(today) < 1.0 and share(prev) < 1.0:
        blind = sorted(set(today["open"]) - set(today["reached"]) - set(prev["reached"]))
        out.append("WARN coverage: reached share below 100%% on %s and %s (%d%% and %d%%); never reached on both days (%d): %s"
                   % (prev["day"], day, round(100 * share(prev)), round(100 * share(today)), len(blind),
                      " ".join(blind[:12]) + (" and %d more" % (len(blind) - 12) if len(blind) > 12 else "")))
    if today and today["stuck"]:
        out.append("WARN coverage: %d open entries older than %d days" % (today["stuck"], stuck_days))
    return out


def main(argv):
    if len(argv) < 2:
        sys.stderr.write("usage: fz_pipecov.py WORKDIR YYYY-MM-DD\n")
        return 1
    day = dt.date.fromisoformat(argv[1])
    print(line(day_report(argv[0], day)))
    ws = warnings(argv[0], day)
    for w in ws:
        print(w)
    return 2 if any(w.startswith("WARN") for w in ws) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
