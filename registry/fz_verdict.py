"""fz_verdict.py: the `verdict` block of a closed (false-positive / handled-elsewhere) record.

A closure that says "not reproducible", "unknown-flaky" or "transient" rests on a replay. Without
the method, the tree and the function it was run on, nobody can tell a warm replay of one stored
input from a cold, loaded, many-input check. The verdict states that, and it expires.

Standard library only; does not import fz (fz imports this module). Rule 2 applies here too: a
verdict holds names, counts, hashes of trees and dates, never input bytes.
"""
import datetime as dt, json, re

METHODS = ("cold-input", "warm-function", "load", "starved")
STATES = ("unknown-flaky", "not-reproducible")
# days from verdict.date to the default recheck_by
RECHECK_DAYS = {"unknown-flaky": 30, "not-reproducible": 90}
VERDICT_DISPOSITIONS = ("false-positive", "handled-elsewhere")
# Records closed on or after this date (dates.closed, else dates.found) must carry a verdict when
# their notes or class say not reproducible / unknown-flaky / transient. Older records stay valid
# and are counted as "legacy". Same device as LINKS_RULE_FROM in fz.py: a field date, no history.
VERDICT_RULE_FROM = "2026-12-10"
NEXT_ACTION = "replay cold and under load"
KEYS = {"state", "method", "commit", "date", "inputs", "runs", "result", "function", "class",
        "recheck_by"}
# Wording that makes a closure a "not reproducible" claim: the claim itself, or the evidence such
# closures actually give (a replay that passed, a match by function and date that was not replayed).
_CLAIM = (r"not[ -]reproduc|unknown-flaky|transient|flaky|no[ -]repro\b|irreproduc"
          r"|(?:did|does|do|could|can)(?: not|n't)\s+reproduc|cannot reproduce")
_EVIDENCE = r"\b(?:all|\d/\d|\d+ runs?) pass|\bnot replayed\b|\bprobable match\b|\bmain replay pass"
CLAIM = re.compile(_CLAIM, re.I)                         # the explicit claim (used on a bare --reason)
NONREPRO = re.compile(_CLAIM + "|" + _EVIDENCE, re.I)    # claim or evidence, on a whole record
_COMMIT = re.compile(r"[0-9a-f]{7,40}")
_FUNC = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:[./][A-Za-z0-9_]+)*")
_CLASS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")


def _date(s):
    return dt.date.fromisoformat(s)


def _int(x, lo=0):
    return isinstance(x, int) and not isinstance(x, bool) and x >= lo


def claim_text(r):
    return "%s %s" % (r.get("notes") or "", r.get("class") or "")


def claims_not_reproducible(r):
    return bool(NONREPRO.search(claim_text(r)))


def rule_date(r):
    d = r.get("dates") or {}
    return d.get("closed") or d.get("found") or ""


def status(r):
    """none (rule does not apply) | ok (has a verdict) | required (needs one, missing)
    | legacy (needs one in spirit, but was closed before VERDICT_RULE_FROM)."""
    if r.get("verdict") is not None:
        return "ok"
    if r.get("disposition") not in VERDICT_DISPOSITIONS or not claims_not_reproducible(r):
        return "none"
    return "required" if rule_date(r) >= VERDICT_RULE_FROM else "legacy"


def recheck_date(v):
    """The date the verdict expires: recheck_by, else date + RECHECK_DAYS[state]."""
    if v.get("recheck_by"):
        return _date(v["recheck_by"])
    return _date(v["date"]) + dt.timedelta(days=RECHECK_DAYS[v["state"]])


def verdict_errors(fid, r, today):
    """(errors, warnings) for r['verdict']; ([], []) when there is none."""
    v = r.get("verdict")
    if v is None:
        return [], []
    at, errs, warns = "%s: verdict" % fid, [], []
    if r.get("disposition") not in VERDICT_DISPOSITIONS:
        errs.append("%s only applies to %s" % (at, " or ".join(VERDICT_DISPOSITIONS)))
    if not isinstance(v, dict):
        return errs + ["%s must be an object" % at], warns
    extra = set(v) - KEYS
    if extra:
        errs.append("%s has unknown keys: %s" % (at, ", ".join(sorted(extra))))
    if v.get("state") not in STATES:
        errs.append("%s.state must be one of %s" % (at, STATES))
    m = v.get("method")
    mok = isinstance(m, list) and m and all(x in METHODS for x in m) and len(set(m)) == len(m)
    if not mok:
        errs.append("%s.method must be a non-empty list of distinct values from %s" % (at, METHODS))
    c = v.get("commit")
    if not (isinstance(c, str) and _COMMIT.fullmatch(c)):
        errs.append("%s.commit must be the replayed tree as 7-40 lowercase hex characters" % at)
    vd = None
    try:
        vd = _date(v.get("date"))
        if vd > today:
            errs.append("%s.date %s is in the future" % (at, v["date"]))
    except (ValueError, TypeError):
        errs.append("%s.date must be an ISO date" % at)
    n = v.get("inputs")
    if not _int(n):
        errs.append("%s.inputs must be a non-negative integer" % at)
    elif mok and "cold-input" in m and n < 1:
        errs.append("%s.inputs must be at least 1 for method cold-input" % at)
    runs, runs_ok = v.get("runs"), False
    if not isinstance(runs, dict) or not all(_int(x, 1) for x in runs.values()):
        errs.append("%s.runs must map each method to a run count (per input) of at least 1" % at)
    elif mok and set(runs) != set(m):
        errs.append("%s.runs must have exactly the keys of method: %s" % (at, ", ".join(m)))
    else:
        runs_ok = True
    res, res_ok = v.get("result"), False
    if not (isinstance(res, dict) and set(res) == {"pass", "fail"}
            and _int(res["pass"]) and _int(res["fail"])):
        errs.append("%s.result must be {\"pass\": N, \"fail\": N} with counts >= 0" % at)
    elif res["pass"] + res["fail"] < 1:
        errs.append("%s.result has no run at all" % at)
    else:
        res_ok = True
    if mok and runs_ok and res_ok and _int(n) and set(m) <= {"cold-input", "warm-function"}:
        want = n * sum(runs.values())
        if res["pass"] + res["fail"] != want:
            errs.append("%s.result counts %d runs but inputs x runs is %d" %
                        (at, res["pass"] + res["fail"], want))
    for k, rx in (("function", _FUNC), ("class", _CLASS)):
        s = v.get(k)
        if not (isinstance(s, str) and rx.fullmatch(s)):
            errs.append("%s.%s must be a bare name (no quotes, spaces, hex escapes or bytes)" % (at, k))
    rb = v.get("recheck_by")
    if rb is not None:
        try:
            if vd and _date(rb) < vd:
                errs.append("%s.recheck_by is before date" % at)
        except (ValueError, TypeError):
            errs.append("%s.recheck_by must be an ISO date" % at)
    if errs:
        return errs, warns
    if v["state"] == "not-reproducible" and not ("cold-input" in m and ("load" in m or "starved" in m)):
        warns.append("%s: not-reproducible rests on method %s; it did not run cold-input and "
                     "load or starved, which a warm replay cannot show" % (fid, "+".join(m)))
    rd = recheck_date(v)
    if rd < today:
        warns.append("%s: verdict recheck overdue since %s (%dd): %s" %
                     (fid, rd.isoformat(), (today - rd).days, NEXT_ACTION))
    return errs, warns


def check_record(fid, r, today):
    """Everything `fz.py check` says about verdicts for one record: (errors, warnings)."""
    errs, warns = verdict_errors(fid, r, today)
    dc = (r.get("dates") or {}).get("closed")
    if dc is not None:
        try:
            _date(dc)
        except (ValueError, TypeError):
            errs.append("%s: bad date closed=%s" % (fid, dc))
    if status(r) == "required":
        errs.append("%s: %s record says not reproducible, unknown-flaky or transient but has no verdict "
                    "(method, commit, function, class, expiry); required for records closed on or after %s"
                    % (fid, r.get("disposition"), VERDICT_RULE_FROM))
    return errs, warns


def legacy_ids(recs):
    return [r["id"] for r in recs if status(r) == "legacy"]


def cell(r, today):
    """The Verdict column of `fz.py list`."""
    s = status(r)
    v = r.get("verdict")
    if s == "legacy":
        return "legacy (no verdict)"
    if s == "required":
        return "MISSING"
    if not isinstance(v, dict) or v.get("state") not in STATES:
        return "-"
    try:
        rd = recheck_date(v)
    except (ValueError, TypeError, KeyError):
        return "%s (invalid)" % v["state"]
    return "%s until %s%s" % (v["state"], rd.isoformat(), " OVERDUE" if rd < today else "")


def open_state(r):
    """True for a record whose verdict is unknown-flaky: shown by `list` without --all."""
    v = r.get("verdict")
    return isinstance(v, dict) and v.get("state") == "unknown-flaky"


def due_entries(r, lim, today):
    """(date, id, text) rows for `fz.py due`: verdicts whose recheck date is overdue or within lim."""
    v = r.get("verdict")
    if not isinstance(v, dict) or v.get("state") not in STATES:
        return []
    try:
        rd = recheck_date(v)
    except (ValueError, TypeError, KeyError):
        return []
    if rd > lim:
        return []
    when = "OVERDUE %dd" % (today - rd).days if rd < today else "in %dd" % (rd - today).days
    return [(rd, r["id"], "VERDICT RECHECK (%s, %s): %s" % (when, v["state"], NEXT_ACTION))]


# ---- intake flags ----

def add_arguments(it):
    g = it.add_argument
    g("--verdict-json", metavar="FILE",
      help="verdict as a JSON object (fields below); the --verdict-* flags override it")
    g("--verdict-state", choices=STATES, help="default: unknown-flaky if the reason says flaky, else not-reproducible")
    g("--verdict-method", help="comma list of %s" % ", ".join(METHODS))
    g("--verdict-commit", help="the tree replayed (7-40 hex)")
    g("--verdict-date", help="ISO date of the check (default today)")
    g("--verdict-inputs", type=int, help="number of stored inputs replayed")
    g("--verdict-runs", help="runs per input and method, e.g. cold-input=5,load=3")
    g("--verdict-pass", type=int, help="passing runs"); g("--verdict-fail", type=int, help="failing runs")
    g("--verdict-function", help="the Fuzz function the verdict speaks about")
    g("--verdict-class", help="the failure class the verdict speaks about")
    g("--verdict-recheck-by", help="ISO date (default: date + 30 days unknown-flaky, + 90 not-reproducible)")


_FLAGS = ("state", "method", "commit", "date", "inputs", "runs", "pass", "fail", "function", "class",
          "recheck_by")


def from_args(a, today, reason):
    """Build the verdict from --verdict-json and --verdict-* flags: (verdict or None, error or None)."""
    v = {}
    path = getattr(a, "verdict_json", None)
    if path:
        try:
            with open(path) as f:
                v = json.load(f)
        except (OSError, ValueError) as e:
            return None, "--verdict-json %s: %s" % (path, e)
        if not isinstance(v, dict):
            return None, "--verdict-json %s: must hold one JSON object" % path
    given = {k: getattr(a, "verdict_" + k, None) for k in _FLAGS}
    given = {k: x for k, x in given.items() if x is not None}
    if not v and not given:
        return None, None
    try:
        if "method" in given:
            given["method"] = [x.strip() for x in given["method"].split(",") if x.strip()]
        if "runs" in given:
            given["runs"] = {k.strip(): int(n) for k, n in (p.split("=", 1) for p in given["runs"].split(","))}
    except ValueError:
        return None, "--verdict-runs must look like cold-input=5,load=3"
    if "pass" in given or "fail" in given:
        v["result"] = {"pass": given.pop("pass", None), "fail": given.pop("fail", None)}
    v.update(given)
    v.setdefault("date", today.isoformat())
    if "state" not in v:
        v["state"] = "unknown-flaky" if re.search(r"flaky", reason or "", re.I) else "not-reproducible"
    return v, None


def gate(a, r, reason, today):
    """Attach the verdict the flags describe to r, then refuse (return text) if r would need one and
    has none or an invalid one. r must already carry its new disposition, notes and dates.closed."""
    v, err = from_args(a, today, reason)
    if err:
        return err
    if v is not None:
        r["verdict"] = v
    errs, _ = check_record(r["id"], r, today)
    if errs:
        return ("refused: %s\n  give the verdict with --verdict-method, --verdict-commit, --verdict-function, "
                "--verdict-class, --verdict-inputs, --verdict-runs, --verdict-pass, --verdict-fail "
                "(or --verdict-json FILE)" % "; ".join(errs))
    return None


# ---- verdicts-report ----

_HEX = re.compile(r"\b[0-9a-f]{7,12}\b|\b[0-9a-f]{40}\b")
_DATE = re.compile(r"\b20\d\d-\d\d-\d\d\b")
_FUZZ = re.compile(r"\bFuzz[A-Za-z0-9_]+")


def _hex_tokens(t):
    return sorted({x for x in _HEX.findall(t) if re.search(r"\d", x) and re.search(r"[a-f]", x)})


def method_hint(t):
    """Method suggested by the wording only; always a guess, printed as such."""
    out = []
    if re.search(r"\bcold\b", t, re.I):
        out.append("cold-input")
    if re.search(r"\bunder load\b|\bload test|\bstress", t, re.I):
        out.append("load")
    if re.search(r"\bstarv", t, re.I):
        out.append("starved")
    if re.search(r"\breplay|\bre-?ran\b|\brerun", t, re.I) and not re.search(r"\bnot replayed|without replay", t, re.I):
        out.append("warm-function")
    return out


def report_rows(recs):
    rows = []
    for r in recs:
        s = status(r)
        if s not in ("required", "legacy"):
            continue
        t = r.get("notes") or ""
        fn = next((p for c in r.get("crashers") or [] for p in c.split("/") if p.startswith("Fuzz")), None) \
            or next(iter(_FUZZ.findall("%s %s" % (r.get("title") or "", t))), None)
        dts = _DATE.findall(t)
        rows.append({
            "id": r["id"], "disposition": r["disposition"], "status": s, "function": fn,
            "class": r.get("class"), "method": method_hint(t), "commits": _hex_tokens(t),
            "date": dts[0] if dts else None, "found": (r.get("dates") or {}).get("found"),
            "unknown_flaky": "unknown-flaky" in claim_text(r).lower(),
        })
    return rows


def report(recs):
    """Read-only text: which records would need a verdict and what the record already says."""
    rows = report_rows(recs)
    L = ["verdicts-report (read only, no record is changed): closed records whose notes or class say not "
         "reproducible, unknown-flaky or transient and that have no verdict", ""]
    for x in rows:
        L.append("%s [%s, %s] function=%s class=%s" % (
            x["id"], x["disposition"], x["status"], x["function"] or "unknown", x["class"]))
        L.append("    method: %s" % (("%s (guessed from the wording; replay of the whole function is warm, "
                                      "cold and load not shown)" % "+".join(x["method"]))
                                     if x["method"] else "unknown"))
        L.append("    commit: %s" % (("candidates %s (hex tokens in the notes: tree or input hash, unconfirmed)"
                                      % ", ".join(x["commits"])) if x["commits"] else "unknown"))
        L.append("    date: %s" % (x["date"] + " (in the notes)" if x["date"] else
                                   "%s (dates.found; check date unknown)" % x["found"]))
    n = len(rows)
    cnt = lambda f: sum(1 for x in rows if f(x))
    L += ["",
          "summary: %d record(s) would need a verdict" % n,
          "  by rule: required now (closed on or after %s): %d | legacy (closed earlier, stay valid): %d"
          % (VERDICT_RULE_FROM, cnt(lambda x: x["status"] == "required"), cnt(lambda x: x["status"] == "legacy")),
          "  by disposition: false-positive %d | handled-elsewhere %d"
          % (cnt(lambda x: x["disposition"] == "false-positive"), cnt(lambda x: x["disposition"] == "handled-elsewhere")),
          "  unknown-flaky named in notes or class: %d" % cnt(lambda x: x["unknown_flaky"]),
          "  method unknown: %d | method guessed from wording: %d" % (cnt(lambda x: not x["method"]), cnt(lambda x: x["method"])),
          "  commit unknown: %d | commit candidates in notes: %d" % (cnt(lambda x: not x["commits"]), cnt(lambda x: x["commits"])),
          "  function unknown: %d" % cnt(lambda x: not x["function"]),
          "  check date unknown: %d" % cnt(lambda x: not x["date"])]
    return "\n".join(L)
