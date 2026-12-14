"""fz_ai_triage_eval.py: offline evaluation of fz_ai_triage against the 2026-12-10 review.

Report only.  Never writes to registry/findings, never stores crash bytes (inputs are named by
record id only), never calls the model unless --run is given AND ANTHROPIC_API_KEY is set.

What it does
  1. Parses the ground truth (appendix table of the review) into 65 rows.
  2. Rebuilds, per record, the record dict as it was FIRST committed (git history), and the
     input fz_ai_triage would have seen for it.  No replay output of these records survives
     (rule 2: nothing kept), so Stage 1 runs on an empty replay list, exactly what the script
     does when it has no output.  Two input modes:
       as-filed  id/module/scope/class/title of the first commit (leaks diagnosis: see report)
       blind     only module, scope and fuzz function (no class, no title)
  3. Maps the script's output (root_cause_class, attacker_control, ...) to the review's verdicts
     (map_note).  With --run the model is called and the mapped verdict is scored; without it
     only input assembly, the structural ceiling and the baselines are computed.
  4. Baselines: all-false-positive; leave-one-out majority by fuzz function; copy of the
     as-filed class (labelled circular: the class is a diagnosis).

Usage: python3 registry/fz_ai_triage_eval.py [--json OUT] [--run]
"""
import argparse, collections, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fz_ai_triage

REPO = os.environ.get("FZ_REPO") or os.path.dirname(HERE)   # the data repo (fuzz-corpus) holds docs/triage
REVIEW = os.path.join(REPO, "docs", "triage", "2026-12-10-false-positives-review.md")

VERDICTS = ["false-positive", "real", "not-reportable", "unresolved"]
# Review cause code -> verdict used for scoring (documented in the evaluation note).
CAUSE_TO_VERDICT = {
    "O-SPEC": "false-positive", "O-GAP": "false-positive", "O-SYS": "false-positive",
    "B-CAL": "false-positive", "H-GEN": "false-positive", "R-ENV": "false-positive",
    "FIX": "real", "P-OK": "not-reportable", "UNK": "unresolved",
}
# Script taxonomy classes that say "the oracle or replay is wrong", not "the library is".
_FP_CLASSES = {"oracle", "oracle-drift", "oracle-too-strict", "oracle-violation", "replay-false-ok"}
# Best cause code each taxonomy class could ever evidence (structural ceiling; None = none).
CLASS_TO_CAUSE = {"oracle-too-strict": "O-SPEC", "oracle-drift": "O-GAP", "oracle-violation": "O-SYS",
                  "replay-false-ok": "R-ENV", "oracle": None}


def log(msg):
    print("eval: " + msg, file=sys.stderr)


def parse_truth(path=REVIEW):
    rows = []
    for ln in open(path, encoding="utf-8"):
        if not ln.startswith("| KFZ-"):
            continue
        c = [x.strip() for x in ln.strip().strip("|").split("|")]
        rows.append({"id": c[0], "disposition": c[1], "title": c[2], "cause": c[3],
                     "verdict": CAUSE_TO_VERDICT[c[3]]})
    return rows


def git(*args):
    return subprocess.check_output(["git", "-C", REPO] + list(args), text=True)


def first_version(rid):
    """The record exactly as first committed (what existed when it was created)."""
    p = "registry/findings/%s.json" % rid
    sha = git("log", "--diff-filter=A", "--format=%H", "--", p).split()[-1]
    return sha, json.loads(git("show", "%s:%s" % (sha, p)))


def fuzz_func(row):
    m = re.match(r"(Fuzz\w+)", row["title"])
    return m.group(1) if m else ""


def build_input(row, mode):
    sha, d = first_version(row["id"])
    fn = fuzz_func(row)
    if mode == "blind":
        rec = {"id": d["id"], "module": d.get("module", ""), "scope": d.get("scope", "unknown")}
    else:
        rec = {k: d.get(k, "") for k in ("id", "module", "scope", "class", "title")}
    ev = fz_ai_triage.gather_evidence(rec, [], fuzz_func=fn)
    return {"rec": rec, "ev": ev, "prompt": fz_ai_triage.build_prompt(rec, ev),
            "first_sha": sha[:12], "filed_class": d.get("class", ""),
            "via_intake": "(intake " in d.get("title", "")}


def map_note(note):
    """Script output -> review verdict.  The script has no verdict field and cannot express
    handled-elsewhere, not-reportable or unresolved; a note it did not produce is 'no-output'."""
    if not note or note.get("status") in ("skipped", "error"):
        return "no-output"
    if note.get("root_cause_class") in _FP_CLASSES:
        return "false-positive"
    return "real"


def confusion(truth, pred, labels):
    m = {t: collections.Counter() for t in labels}
    for t, p in zip(truth, pred):
        m[t][p] += 1
    return m


def loo_function_majority(rows):
    by = collections.defaultdict(list)
    for i, r in enumerate(rows):
        by[fuzz_func(r) or r["title"]].append(i)
    glob = collections.Counter(r["verdict"] for r in rows).most_common(1)[0][0]
    out = []
    for i, r in enumerate(rows):
        others = [rows[j]["verdict"] for j in by[fuzz_func(r) or r["title"]] if j != i]
        out.append(collections.Counter(others).most_common(1)[0][0] if others else glob)
    return out


def class_copy(filed_class):
    """Circular baseline: read the verdict off the class the record was filed with."""
    if re.search(r"oracle|false-positive|harness|infra|differential|drift", filed_class):
        return "false-positive"
    if filed_class in ("handled-elsewhere", "unknown-flaky"):
        return "unresolved"
    return "real"


def score(rows, pred):
    t = [r["verdict"] for r in rows]
    agree = sum(a == b for a, b in zip(t, pred))
    fp_idx = [i for i, r in enumerate(rows) if r["disposition"] == "false-positive"]
    fp_as_fp = sum(pred[i] == "false-positive" for i in fp_idx)
    dangerous = [r["id"] for r, p in zip(rows, pred)
                 if r["verdict"] in ("real",) and p == "false-positive"]
    return {"agree": agree, "n": len(rows), "fp43_labelled_fp": fp_as_fp, "fp43": len(fp_idx),
            "fp43_sent_to_human_as_real": len(fp_idx) - fp_as_fp, "dangerous_real_as_fp": dangerous}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", help="write the machine-readable result here (not into registry/)")
    ap.add_argument("--run", action="store_true", help="call the model (needs ANTHROPIC_API_KEY)")
    a = ap.parse_args()
    rows = parse_truth()
    log("ground truth: %d rows from %s" % (len(rows), os.path.relpath(REVIEW, REPO)))
    res = {"n": len(rows), "truth_counts": dict(collections.Counter(r["verdict"] for r in rows))}

    for mode in ("as-filed", "blind"):
        ins = [build_input(r, mode) for r in rows]
        sizes = [len(i["prompt"]) for i in ins]
        body = [i["prompt"].split("DETERMINISTIC EVIDENCE:")[1].split("REGISTRY CLASS TAXONOMY")[0] for i in ins]
        res["input_" + mode] = {
            "prompt_chars_min": min(sizes), "prompt_chars_max": max(sizes),
            "prompt_chars_mean": round(sum(sizes) / len(sizes)),
            "distinct_evidence_blocks": len(set(body)),
            "quality": dict(collections.Counter(i["ev"]["quality"] for i in ins)),
            "via_intake": sum(i["via_intake"] for i in ins),
            "with_fuzz_func": sum(bool(i["ev"]["fuzz_func"]) for i in ins),
        }
        log("%s: %d prompts, %d distinct evidence blocks, via_intake=%d" %
            (mode, len(ins), len(set(body)), res["input_" + mode]["via_intake"]))
        if mode == "as-filed":
            filed = [i["filed_class"] for i in ins]

    # structural ceiling: best case the taxonomy could evidence each cause code
    reach = collections.defaultdict(lambda: {"n": 0, "expressible": 0})
    causes_expressible = {v for v in CLASS_TO_CAUSE.values() if v}
    for r in rows:
        reach[r["cause"]]["n"] += 1
        reach[r["cause"]]["expressible"] = r["cause"] in causes_expressible
    res["cause_reachable_in_taxonomy"] = {k: dict(v) for k, v in reach.items()}
    res["verdicts_script_can_emit"] = ["false-positive", "real"]

    t = [r["verdict"] for r in rows]
    base = {
        "all-false-positive": ["false-positive"] * len(rows),
        "leave-one-out function majority": loo_function_majority(rows),
        "copy of as-filed class (circular)": [class_copy(c) for c in filed],
    }
    res["baselines"] = {}
    for name, pred in base.items():
        s = score(rows, pred)
        s["confusion"] = {k: dict(v) for k, v in confusion(t, pred, VERDICTS).items()}
        res["baselines"][name] = s
        log("baseline %-36s agree %d/%d, dangerous=%s" % (name, s["agree"], s["n"], s["dangerous_real_as_fp"]))

    if a.run:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            log("--run requested but ANTHROPIC_API_KEY is not set: model stage NOT run")
            res["model_run"] = "not-run: no ANTHROPIC_API_KEY"
        else:
            for mode in ("as-filed", "blind"):
                preds, notes = [], []
                for r in rows:
                    i = build_input(r, mode)
                    n = fz_ai_triage.reason_about_triage(i["rec"], i["ev"])
                    notes.append({"id": r["id"], "root_cause_class": n.get("root_cause_class"),
                                  "attacker_control": n.get("attacker_control"), "status": n.get("status", "ok")})
                    preds.append(map_note(n))
                s = score(rows, [p if p != "no-output" else "real" for p in preds])
                s["notes"] = notes
                res.setdefault("model_run", {})[mode] = s
    else:
        res["model_run"] = "not-run: --run not given"
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=1, sort_keys=True)
        log("wrote " + a.json)
    print(json.dumps(res, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
