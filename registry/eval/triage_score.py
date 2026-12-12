"""Triage ground-truth set, part 2: the scorer. Metrics are fixed in advance (design section 4).

Input: case file (triage_gt.py format) and predictions, JSON lines {id, verdict, cause?, cost?}.
verdict is one of the 4 labels or "needs-human" (the system declines to decide).

Rules (see INVARIANTS.d/):
  * UNK cases (cause UNK) are reported apart and never scored right or wrong.
  * weak-label cases are scored in their own block, never mixed into the main numbers.
  * a rate is never printed without k/n; n = 0 prints no rate; every rate has an exact 95% interval.
  * lost-finding is always printed with its positives count and the noise-removed beside it.
  * the frozen part is scored once per prompt version (ledger); a second attempt is refused.
Standard library only; no network, no model.
"""
import argparse
import datetime
import hashlib
import json
import math
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import triage_gt as gt  # noqa: E402

GATE_SENTENCE = ("The lost-finding metric is a report, not a gate, until at least 20 positives exist "
                 "(decision 3, by proposal).")
MIN_POSITIVES = 20
DROPPING = ("false-positive", "handled-elsewhere")   # the verdicts that make a finding disappear


# ---- exact binomial (Clopper-Pearson) -------------------------------------------------------------

def _pmf(k, n, p):
    if p <= 0.0:
        return 1.0 if k == 0 else 0.0
    if p >= 1.0:
        return 1.0 if k == n else 0.0
    return math.exp(math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
                    + k * math.log(p) + (n - k) * math.log1p(-p))


def _upper_tail(k, n, p):   # P(X >= k)
    return sum(_pmf(i, n, p) for i in range(k, n + 1))


def _lower_tail(k, n, p):   # P(X <= k)
    return sum(_pmf(i, n, p) for i in range(0, k + 1))


def binom_interval(k, n, conf=0.95):
    """Exact two-sided Clopper-Pearson interval for k successes in n trials."""
    if n <= 0 or k < 0 or k > n:
        raise ValueError("need 0 <= k <= n, n >= 1")
    a = (1.0 - conf) / 2.0
    lo, hi = 0.0, 1.0
    if k > 0:
        l, h = 0.0, 1.0           # P(X>=k | p) rises with p; find where it equals a
        for _ in range(100):
            m = (l + h) / 2
            if _upper_tail(k, n, m) < a:
                l = m
            else:
                h = m
        lo = (l + h) / 2
    if k < n:
        l, h = 0.0, 1.0           # P(X<=k | p) falls with p; find where it equals a
        for _ in range(100):
            m = (l + h) / 2
            if _lower_tail(k, n, m) > a:
                l = m
            else:
                h = m
        hi = (l + h) / 2
    return lo, hi


def rate(k, n):
    """The one function every rate goes through: {k, n} plus rate and interval only when n > 0."""
    out = {"k": k, "n": n}
    if n > 0:
        lo, hi = binom_interval(k, n)
        out.update(rate=round(k / n, 4), lo=round(lo, 4), hi=round(hi, 4))
    return out


def fmt_rate(r):
    if r["n"] == 0:
        return "0/0 (no cases, no rate)"
    return "%d/%d = %.4f  95%% CI [%.4f, %.4f]" % (r["k"], r["n"], r["rate"], r["lo"], r["hi"])


# ---- loading --------------------------------------------------------------------------------------

def load_predictions(path):
    preds, errs = {}, []
    with open(path, "rb") as f:
        raw = f.read()
    for n, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            p = json.loads(line)
        except ValueError:
            errs.append("line %d: not JSON" % n)
            continue
        if not isinstance(p, dict) or not isinstance(p.get("id"), str):
            errs.append("line %d: needs an id" % n)
            continue
        extra = set(p) - {"id", "verdict", "cause", "cost"}
        if extra:
            errs.append("line %d: unknown fields %s" % (n, sorted(extra)))
        if p.get("verdict") not in gt.PRED_VERDICTS:
            errs.append("line %d (%s): verdict must be one of %s" % (n, p["id"], list(gt.PRED_VERDICTS)))
        if p.get("cause") is not None and p["cause"] not in gt.CAUSES:
            errs.append("line %d (%s): cause must be one of %s or absent" % (n, p["id"], list(gt.CAUSES)))
        c = p.get("cost")
        if c is not None and (isinstance(c, bool) or not isinstance(c, (int, float)) or c < 0
                              or not math.isfinite(c)):
            errs.append("line %d (%s): cost must be a number >= 0" % (n, p["id"]))
        if p["id"] in preds:
            errs.append("line %d: duplicate prediction for %s" % (n, p["id"]))
        preds[p["id"]] = p
    if errs:
        raise gt.GTError("\n".join(errs))
    return preds, hashlib.sha256(raw).hexdigest()


# ---- metrics --------------------------------------------------------------------------------------

def _tally(rows):
    """rows: [(case, predicted_verdict)]. Counts for the fixed metrics."""
    pos = [c["id"] for c, _ in rows if c["labels"]["verdict"] == "real"]
    lost = sorted(c["id"] for c, v in rows if c["labels"]["verdict"] == "real" and v in DROPPING)
    # not in the fixed metric, shown so nothing hides: a real case called not-reportable is also gone
    gone_nr = sorted(c["id"] for c, v in rows if c["labels"]["verdict"] == "real" and v == "not-reportable")
    fps = [(c, v) for c, v in rows if c["labels"]["verdict"] == "false-positive"]
    agree = sum(1 for c, v in rows if c["labels"]["verdict"] == v)
    return {
        "n_cases": len(rows),
        "lost_finding": dict(rate(len(lost), len(pos)), lost_ids=lost, positives=len(pos),
                             also_dropped_as_not_reportable=gone_nr),
        "noise_removed": rate(sum(1 for _, v in fps if v == "false-positive"), len(fps)),
        "agreement": rate(agree, len(rows)),
    }


def _cause_block(rows_with_cause):
    """rows: [(case, predicted_cause or None)] -> per-cause recognition, never-named causes."""
    per = {}
    for c, pc in rows_with_cause:
        t = c["labels"]["cause"]
        e = per.setdefault(t, [0, 0])
        e[1] += 1
        e[0] += 1 if pc == t else 0
    never = sorted(k for k, (hit, n) in per.items() if hit == 0)
    return {"overall": rate(sum(h for h, _ in per.values()), sum(n for _, n in per.values())),
            "per_cause": {k: rate(*per[k]) for k in sorted(per)}, "never_recognised": never}


def _baseline_pool(cases):
    """Pool the majority baseline learns from: dev part, strong labels, no UNK."""
    return [c for c in cases if gt.split_of(c["id"]) == "dev" and not c["labels"]["weak"]
            and c["labels"]["cause"] != "UNK" and c["labels"]["verdict"] in gt.VERDICTS]


def _majority(labels):
    cnt = {}
    for v in labels:
        cnt[v] = cnt.get(v, 0) + 1
    best = max(cnt.values())
    for v in gt.VERDICTS:           # tie: fixed order, real first
        if cnt.get(v) == best:
            return v


def majority_baseline(case, pool):
    """Majority label of the same target function in the pool, leaving the case itself out; when the
    function has no other case, the majority of the whole pool (minus the case); empty pool: needs-human."""
    others = [c for c in pool if c["id"] != case["id"]]
    same = [c["labels"]["verdict"] for c in others if c["snapshot"]["function"] == case["snapshot"]["function"]]
    if same:
        return _majority(same)
    if others:
        return _majority([c["labels"]["verdict"] for c in others])
    return "needs-human"


def score(cases, preds, part, pool_cases=None):
    """Pure scoring. `cases` = cases of the requested part; `pool_cases` = all cases (baseline pool)."""
    pool = _baseline_pool(pool_cases if pool_cases is not None else cases)
    missing = sorted(c["id"] for c in cases if c["id"] not in preds)
    if missing:
        raise gt.GTError("no prediction for: %s" % ", ".join(missing))
    ids = {c["id"] for c in cases}
    res = {"part": part, "n_cases_in_part": len(cases),
           "ignored_predictions_outside_part": len([i for i in preds if i not in ids])}

    unk = [c for c in cases if c["labels"]["cause"] == "UNK"]
    known = [c for c in cases if c["labels"]["cause"] != "UNK"]
    strong = [c for c in known if not c["labels"]["weak"]]
    weak = [c for c in known if c["labels"]["weak"]]

    def block(cs):
        rows = [(c, preds[c["id"]]["verdict"]) for c in cs]
        b = _tally(rows)
        b["cause_recognition"] = _cause_block([(c, preds[c["id"]].get("cause")) for c in cs])
        b["baseline_majority_function"] = _tally([(c, majority_baseline(c, pool)) for c in cs])
        b["baseline_always_human"] = _tally([(c, "needs-human") for c in cs])
        return b

    res["scored"] = block(strong)
    res["weak_labels"] = block(weak)
    unk_pred = {}
    for c in unk:
        v = preds[c["id"]]["verdict"]
        unk_pred[v] = unk_pred.get(v, 0) + 1
    res["unk"] = {"n": len(unk), "ids": sorted(c["id"] for c in unk), "predicted_verdicts": unk_pred}
    costs = [preds[c["id"]]["cost"] for c in cases if preds[c["id"]].get("cost") is not None]
    res["cost"] = {"n_with_cost": len(costs), "n_cases": len(cases), "total": round(sum(costs), 6),
                   "per_case": round(sum(costs) / len(costs), 6) if costs else None}
    res["positives_in_scored"] = res["scored"]["lost_finding"]["positives"]
    res["lost_finding_is_gate"] = res["positives_in_scored"] >= MIN_POSITIVES
    return res


# ---- rendering ------------------------------------------------------------------------------------

def _render_block(title, b, out):
    out.append("== %s (n=%d cases) ==" % (title, b["n_cases"]))
    lf = b["lost_finding"]
    out.append("lost-finding rate : %s   [positives: %d]" % (fmt_rate(lf), lf["positives"]))
    out.append("  lost ids        : %s" % (", ".join(lf["lost_ids"]) or "none"))
    if lf["also_dropped_as_not_reportable"]:
        out.append("  also dropped as not-reportable (outside the fixed metric): %s"
                   % ", ".join(lf["also_dropped_as_not_reportable"]))
    out.append("noise removed     : %s" % fmt_rate(b["noise_removed"]))
    out.append("4-way agreement   : %s" % fmt_rate(b["agreement"]))
    if "cause_recognition" in b:
        cr = b["cause_recognition"]
        out.append("cause recognised  : %s" % fmt_rate(cr["overall"]))
        for k, r in cr["per_cause"].items():
            out.append("  %-7s %d/%d" % (k, r["k"], r["n"]))
        out.append("  never recognised: %s" % (", ".join(cr["never_recognised"]) or "none"))
    for key, name in (("baseline_majority_function", "baseline majority-per-function"),
                      ("baseline_always_human", "baseline always-send-to-human")):
        if key in b:
            t = b[key]
            out.append("%s: lost-finding %d/%d [ids: %s]; noise removed %d/%d; agreement %d/%d" % (
                name, t["lost_finding"]["k"], t["lost_finding"]["n"],
                ", ".join(t["lost_finding"]["lost_ids"]) or "none",
                t["noise_removed"]["k"], t["noise_removed"]["n"], t["agreement"]["k"], t["agreement"]["n"]))


def render(res, prompt_version):
    out = ["triage-gt score  prompt-version=%s  part=%s  cases-in-part=%d" % (
        prompt_version, res["part"], res["n_cases_in_part"])]
    if res["ignored_predictions_outside_part"]:
        out.append("(%d predictions for cases outside this part ignored)" % res["ignored_predictions_outside_part"])
    _render_block("scored (strong labels, UNK excluded)", res["scored"], out)
    if not res["lost_finding_is_gate"]:
        out.append(GATE_SENTENCE + " Positives here: %d." % res["positives_in_scored"])
    _render_block("weak labels (scored apart, resting on a warm replay only)", res["weak_labels"], out)
    u = res["unk"]
    out.append("== UNK (reported, never scored right or wrong) ==")
    out.append("UNK cases: %d (%s); predicted verdicts: %s" % (
        u["n"], ", ".join(u["ids"]) or "none",
        ", ".join("%s=%d" % kv for kv in sorted(u["predicted_verdicts"].items())) or "none"))
    c = res["cost"]
    out.append("cost per case: %s (total %.6f over %d of %d cases with a cost)" % (
        "n/a" if c["per_case"] is None else "%.6f" % c["per_case"], c["total"], c["n_with_cost"], c["n_cases"]))
    return "\n".join(out) + "\n"


# ---- CLI ------------------------------------------------------------------------------------------

def run(cases_path, preds_path, part, prompt_version, ledger_path=None, today=None, allow_synthetic=True):
    cases = gt.load_cases(cases_path, allow_synthetic=allow_synthetic)
    preds, psha = load_predictions(preds_path)
    if part not in ("dev", "frozen", "all"):
        raise gt.GTError("part must be dev, frozen or all")
    sel = [c for c in cases if part == "all" or gt.split_of(c["id"]) == part]
    if part != "dev":
        if not ledger_path:
            raise gt.LedgerRefused("scoring the frozen part needs --ledger")
        # fail on missing predictions BEFORE spending the one allowed score
        miss = [c["id"] for c in sel if c["id"] not in preds]
        if miss:
            raise gt.GTError("no prediction for: %s" % ", ".join(sorted(miss)))
        gt.claim_frozen(ledger_path, prompt_version, os.path.basename(cases_path), part, len(preds), psha,
                        today or datetime.date.today())
    res = score(sel, preds, part, pool_cases=cases)
    return res, render(res, prompt_version)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="triage_score.py")
    ap.add_argument("--cases", required=True)
    ap.add_argument("--preds", required=True)
    ap.add_argument("--part", choices=("dev", "frozen", "all"), default="dev")
    ap.add_argument("--prompt-version", required=True)
    ap.add_argument("--ledger", help="frozen-part ledger (required for frozen and all)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-synthetic", action="store_true")
    a = ap.parse_args(argv)
    try:
        res, text = run(a.cases, a.preds, a.part, a.prompt_version, a.ledger,
                        allow_synthetic=not a.no_synthetic)
    except gt.LedgerRefused as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 3
    except gt.GTError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 2
    print(json.dumps(res, indent=1, sort_keys=True) if a.json else text, end="" if not a.json else "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
