"""fz.py lifecycle-check: the finding lifecycle as data, and a read-only check of records against it.

Standard library only. Never writes a record (see INVARIANTS.d/lifecycle-check-read-only.md).

A record opts in with an optional, additive block:
  "lifecycle": {"state": "<state>", "since": "YYYY-MM-DD", "recheck_by": "YYYY-MM-DD", "protocol": true,
                "verdict": {"method": ..., "commit": ..., "runs": ..., "date": ...}, "legacy": true,
                "closed_by": "...", "closed_date": "YYYY-MM-DD"}
Records without the block are not judged (legacy records exist); only "unknown-flaky" in their
verdict/status/lifecycle.state is flagged, because it is never a valid final state.
"""
import datetime as dt, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
TABLE_PATH = os.path.join(HERE, "lifecycle_table.json")
FORBIDDEN = "unknown-flaky"
DISP_STATE = {"false-positive": "false-positive", "handled-elsewhere": "handled-elsewhere",
              "not-reportable": "not-reportable"}
TERMINAL = ("confirmed", "false-positive", "handled-elsewhere", "not-reportable")


def load_table(path=TABLE_PATH):
    with open(path) as f:
        return json.load(f)


def _consumers_ok(where, cons, repo):
    if not isinstance(cons, list) or not cons:
        return ["%s: no consumer" % where]
    errs = []
    for c in cons:
        if not isinstance(c, dict) or c.get("kind") not in ("job", "person") or not str(c.get("ref") or "").strip():
            errs.append("%s: consumer must be {kind: job|person, ref: non-empty}" % where)
        elif c["kind"] == "job" and not os.path.exists(os.path.join(repo, c["ref"])):
            errs.append("%s: consumer job %s does not exist in the repo" % (where, c["ref"]))
    return errs


def table_errors(table, repo=REPO):
    """Problems in the table itself: a state or transition without a consumer, an unknown or unreachable state."""
    errs, states, trans = [], table.get("states", {}), table.get("transitions", [])
    initial = table.get("initial")
    if initial not in states:
        errs.append("initial state %r is not a state" % initial)
    if FORBIDDEN in states:
        errs.append("%s must not be a state (it is `unverified` with recheck_by)" % FORBIDDEN)
    for s, v in states.items():
        errs += _consumers_ok("state %s" % s, v.get("consumers"), repo)
    seen_to = set()
    for t in trans:
        a, b = t.get("from"), t.get("to")
        name = "transition %s -> %s" % (a, b)
        for x in (a, b):
            if x not in states:
                errs.append("%s: unknown state %r" % (name, x))
        errs += _consumers_ok(name, t.get("consumers"), repo)
        seen_to.add(b)
    for s in states:
        if s != initial and s not in seen_to:
            errs.append("state %s has no transition into it" % s)
    return errs


def _date(v):
    return dt.date.fromisoformat(str(v))


def default_recheck_by(since, protocol, table=None):
    days = (table or load_table())["recheck_days"]["protocol" if protocol else "default"]
    return since + dt.timedelta(days=days)


def _strings(r):
    lc = r.get("lifecycle") if isinstance(r.get("lifecycle"), dict) else {}
    v = r.get("verdict")
    out = [lc.get("state"), r.get("status"), v.get("verdict") if isinstance(v, dict) else v]
    return [x for x in out if isinstance(x, str)]


def record_violations(r, today, table):
    """List of (kind, text) for one record. kind: violation | overdue (overdue protocol targets are needs-decision items)."""
    fid, out = r.get("id", "?"), []
    lc = r.get("lifecycle")
    ok_unverified = isinstance(lc, dict) and lc.get("state") == "unverified" and lc.get("recheck_by")
    if FORBIDDEN in _strings(r) and not ok_unverified:
        out.append(("violation", "%s: %s is not a final state; use state unverified with recheck_by" % (fid, FORBIDDEN)))
    if lc is None:
        return out
    if not isinstance(lc, dict):
        return out + [("violation", "%s: lifecycle must be an object" % fid)]
    st = lc.get("state")
    if st not in table["states"]:
        return out + [("violation", "%s: lifecycle.state %r is not in the table" % (fid, st))]
    disp = r.get("disposition")
    if disp in DISP_STATE and st not in (DISP_STATE[disp], "closed"):
        out.append(("violation", "%s: disposition %s but lifecycle.state %s" % (fid, disp, st)))
    if st == "unverified":
        proto = bool(lc.get("protocol"))
        key = "protocol" if proto else "default"
        rb = lc.get("recheck_by")
        if not rb:
            out.append(("violation", "%s: unverified without recheck_by" % fid))
        else:
            try:
                rbd = _date(rb)
            except ValueError:
                return out + [("violation", "%s: bad recheck_by %r" % (fid, rb))]
            try:
                since = _date(lc.get("since") or (r.get("dates") or {}).get("found"))
            except (ValueError, TypeError):
                since = None
                out.append(("violation", "%s: unverified needs lifecycle.since or dates.found to bound recheck_by" % fid))
            if since is not None:
                lim = default_recheck_by(since, proto, table)
                if rbd > lim:
                    out.append(("violation", "%s: recheck_by %s is later than the limit %s (%d days%s)" % (
                        fid, rb, lim, table["recheck_days"][key], ", protocol target" if proto else "")))
            if rbd < today:
                out.append(("overdue", "%s: recheck_by %s is overdue%s" % (fid, rb, " (protocol target)" if proto else "")))
    if st in TERMINAL:
        v = lc.get("verdict")
        missing = [k for k in table["verdict_keys"] if not isinstance(v, dict) or v.get(k) in (None, "")]
        if missing and not lc.get("legacy"):
            out.append(("violation", "%s: %s needs a structured verdict, missing %s (or legacy: true)" % (fid, st, ",".join(missing))))
    if st == "closed" and not (lc.get("closed_by") and lc.get("closed_date")):
        out.append(("violation", "%s: closed needs closed_by and closed_date" % fid))
    return out


def violations(recs, today, table=None):
    table = table or load_table()
    out = []
    for r in recs:
        out += record_violations(r, today, table)
    return out


def run(fz, a):
    """CLI: print table errors and record violations, exit 1 if any. Read only: never calls save()."""
    table = load_table()
    errs = table_errors(table)
    recs = fz.load()
    day = _date(a.day) if getattr(a, "day", None) else fz.today()
    vs = violations(recs, day, table)
    for e in errs:
        print("TABLE:", e)
    for kind, t in vs:
        print("%s: %s" % (kind.upper(), t))
    print("%d records, %d table errors, %d record violations (read only)" % (len(recs), len(errs), len(vs)))
    return 1 if errs or vs else 0
