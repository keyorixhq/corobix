"""Reproduction records of the registry (docs/design/2026-12-10-reproduction-contract.md; engine/repro is the Go twin).

A replay entry is {method, commit, date, runs, fails}, optionally input_hash. method is one of METHODS (the
contract's modes: cold-input, warm-function, load = parallel, starved). The verdict is derived from runs and
fails (derive), never typed. An entry without a method is legacy: either marked "legacy": true, or one of the old
index rows {date, main, verdict} written by fz_replay before the contract. Inputs are named by hash, never by bytes.
testdata shared with the Go package (engine/repro/testdata/derive_cases.json) keeps both derivations equal.
"""
import re

METHODS = ("cold-input", "warm-function", "load", "starved")
_MODE = {"load": "parallel"}           # registry word -> engine mode
FIELDS = ("method", "commit", "date", "runs", "fails")
MIN_STARVED = 300                      # contract section 8, decision 3
BARE = ("not reproducible", "unknown-flaky", "unknown flaky")
_OLD_ROW = {"date", "main", "verdict"}
_commit = re.compile(r"^[0-9a-f]{7,40}$")
_date = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_hash = re.compile(r"^[0-9a-f]{8,64}$")


def is_legacy(e):
    """An entry from before the contract: marked, or an old index row that has no method."""
    return bool(e.get("legacy")) or ("method" not in e and set(e) <= _OLD_ROW)


def check_entry(e):
    """-> list of problems of one replay entry ([] when fine; legacy entries are fine and stay legacy)."""
    if not isinstance(e, dict):
        return ["entry is not an object"]
    if is_legacy(e):
        if e.get("legacy") and "method" in e:
            return ["a legacy entry has no method"]
        return []
    errs = []
    if "method" not in e:
        return ["no method: mark the entry \"legacy\": true or give method, commit, date, runs, fails"]
    for k in FIELDS:
        if k not in e:
            errs.append("missing '%s'" % k)
    if errs:
        return errs
    if e["method"] not in METHODS:
        errs.append("method %r is not one of %s" % (e["method"], ", ".join(METHODS)))
    if not isinstance(e["commit"], str) or not _commit.match(e["commit"]):
        errs.append("commit is not a hex commit id")
    if not isinstance(e["date"], str) or not _date.match(e["date"]):
        errs.append("date is not YYYY-MM-DD")
    r, f = e["runs"], e["fails"]
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (r, f)):
        errs.append("runs and fails must be integers")
    elif r < 1:
        errs.append("runs must be at least 1 (a replay without runs says nothing)")
    elif not 0 <= f <= r:
        errs.append("fails %d is outside 0..runs (%d)" % (f, r))
    if "input_hash" in e and not (isinstance(e["input_hash"], str) and _hash.match(e["input_hash"])):
        errs.append("input_hash must be a hex hash, not the input")
    return errs


def bound(n):
    """Rule of three: zero failures in n runs -> failure rate at most 3/n (about 95%), capped at 1."""
    return 1.0 if n < 1 else min(1.0, 3.0 / n)


def derive(entries):
    """Verdict of the structured entries of one input: {kind, rate, bound, modes}. Raises ValueError on bad input."""
    ents = [e for e in entries if not is_legacy(e)]
    if not ents:
        return {"kind": "legacy", "rate": 0, "bound": 0, "modes": {}}
    for e in ents:
        p = check_entry(e)
        if p:
            raise ValueError("; ".join(p))
    modes = {}
    for e in ents:
        m = _MODE.get(e["method"], e["method"])
        a = modes.setdefault(m, [0, 0])
        a[0] += e["runs"]
        a[1] += e["fails"]
    cold = modes.get("cold-input", [0, 0])
    anyfail = any(f > 0 for _, f in modes.values())
    local = any(f > 0 for m, (_, f) in modes.items() if m in ("warm-function", "cold-input"))
    partial = any(0 < f < r for r, f in modes.values())
    rate = max(f / r for r, f in modes.values())
    if cold[0] >= 3 and cold[1] == cold[0]:
        kind = "deterministic"
    elif not anyfail:
        return {"kind": "not-reproduced", "rate": 0, "bound": max(bound(r) for r, _ in modes.values()), "modes": modes}
    elif not local:
        kind = "load-dependent"
    elif partial:
        kind = "transient"
    else:
        kind = "failed-unsettled"
    return {"kind": kind, "rate": rate if kind in ("transient", "load-dependent") else 0, "bound": 0, "modes": modes}


def can_close(finding_class, verdict):
    """-> (ok, why). Contract section 8: a protocol or timing finding is not closed without cold-input and starved
    (300 starved runs); any failure in any mode, and a legacy record, keep it open."""
    k = verdict["kind"]
    if k == "legacy":
        return False, "a legacy record has no runs and modes: replay it under the contract first"
    if k != "not-reproduced":
        return False, "the input fails in at least one mode (%s): the finding stays open" % k
    if finding_class in ("protocol", "timing"):
        m = verdict["modes"]
        if "cold-input" not in m:
            return False, "a protocol or timing finding needs a cold-input replay before it can be closed"
        if "starved" not in m:
            return False, "a protocol or timing finding needs a starved replay before it can be closed"
        if m["starved"][0] < MIN_STARVED:
            return False, "a protocol or timing finding needs at least %d starved runs, got %d" % (MIN_STARVED, m["starved"][0])
    return True, ""


def check_phrase(s):
    """-> problem or None for a verdict written as text: the bare phrases are not verdicts."""
    n = " ".join(str(s).lower().split()).strip(" .!;:,")
    if not n:
        return "empty verdict"
    for b in BARE:
        if b in n:
            return "%r is not a verdict: say 'not-reproduced in <modes>' with runs and the bound" % b
    if n.startswith(("not-reproduced", "not reproduced")) and not (
            any(m in n for m in ("cold-input", "warm-function", "parallel", "load", "starved")) and "run" in n and re.search(r"\d", n)):
        return "not-reproduced must name the modes and the runs"
    return None


def check_record(rec):
    """-> [problems] for the optional repro.replays list of a finding record (absent is fine)."""
    out = []
    reps = (rec.get("repro") or {}).get("replays")
    if reps is None:
        return out
    if not isinstance(reps, list):
        return ["repro.replays must be a list"]
    for i, e in enumerate(reps):
        for p in check_entry(e):
            out.append("repro.replays[%d]: %s" % (i, p))
        if isinstance(e, dict) and "verdict" in e and not is_legacy(e):
            out.append("repro.replays[%d]: a verdict is derived from runs and fails, not stored" % i)
    return out
