#!/usr/bin/env python3
"""Build the result document, scripts copy and pre-registration inside the corobix-private worktree."""
import csv, json, os, re, shutil, collections

WT = "/tmp/crbx-spec"
RB = os.path.expanduser("~/proj/recall-bench")
TMP = os.path.expanduser("~/tmp/recallprep")
bench = {e["id"]: e for e in json.load(open(os.path.expanduser("~/proj/sagax-research/benchmark.json")))}
man = {r["id"]: r for r in json.load(open(os.path.join(RB, "manifest.json")))}
rows = list(csv.DictReader(open(os.path.join(TMP, "static_check.tsv")), delimiter="\t"))
by = collections.defaultdict(list)
for r in rows:
    by[r["id"]].append(r)

def cls(reason):
    r = reason
    if "unsupported type interface{}" in r: return "interface{} parameter"
    if "slice of non-byte" in r: return "slice of non-byte elements"
    if "variadic" in r: return "variadic function"
    if "from another package" in r: return "interface or type from another package"
    if "unsupported type" in r or "pointer to unsupported" in r: return "unsupported parameter type"
    if "no parameter that carries input" in r: return "no input parameter (scalar-only)"
    if "receiver's state" in r or "needs a constructor" in r: return "needs a call chain (receiver state)"
    if "no generator yet" in r: return "interface without a generator"
    return r[:60] or "?"

table = []
reach = []
blockers = collections.Counter()
for tid in sorted(man):
    syms = by[tid]
    fz = [s["symbol"] for s in syms if s["inventory_status"] == "fuzzable"]
    nf = [s for s in syms if s["inventory_status"] == "not_fuzzable"]
    b = bench[tid]
    if fz:
        verdict = "reachable"
        reach.append(tid)
        why = "fuzzable: " + ", ".join(fz)
        if nf:
            why += "; other named symbols not fuzzable"
    else:
        verdict = "not reachable"
        c = cls(nf[0]["reason"]) if nf else "?"
        blockers[c] += 1
        why = c
    table.append(f"| {tid} | {b['module']} | {b['class']} | {verdict} | {why} |")

n = len(man)
doc = f"""# Recall benchmark, step 1: static check of the 20 entry points (2026-12-09)

Private (corobix-private). No fuzzing was run. Machine: the Mac, engine `crbx-fz 0.1.0-dev` built from `engine-chain` at 5ee8c8a (same as E1-E3), Go 1.27.4.

## Question
For each of the 20 verified fixed bugs in `docs/benchmarks/recall-targets.yaml`: does the engine's API inventory list the entry-point symbol(s) the benchmark names, and does it mark them `fuzzable`? A symbol the generator calls `not_fuzzable` cannot get a harness today, whatever the bug is.

## Method
`experiments/recall/prep.py` fetches the vulnerable and the fixed tree of each target from the Go module proxy (a module path with a sub-package is mapped to its module; the 6 entries whose vulnerable side is a commit use that commit). `ready.sh` makes each tree loadable offline (`go mod tidy -e`, `go mod vendor`; B16 had no `go.mod` and got `go mod init`). `static_check.py` runs `crbx-fz discover --inventory` on the package directory of the vulnerable tree and looks up the named symbols (match by package qualifier and symbol name). All 40 trees fetched with no error.

## Result: {len(reach)} of {n} targets are reachable by the generator
Reachable: {", ".join(reach)}.

| id | library | class | static verdict | reason |
|---|---|---|---|---|
""" + "\n".join(table) + f"""

Blockers among the {n - len(reach)} unreachable targets (first not-fuzzable reason of each):
""" + "\n".join(f"- {k}: {v}" for k, v in blockers.most_common()) + """

## How to read this
- "Not reachable" is a statement about the generator, not about the bug: the bug may be easy to find by hand with a harness that builds an `interface{{}}` target, a proto message or a reader.
- The names in `recall-targets.yaml` are the benchmark's own description of the entry point; I matched them by symbol name and did not check that each symbol is the one the advisory is about. A target counts as reachable if at least one named symbol is fuzzable, which can overstate reach (for example B07, B08 and B11 have a second named symbol that is variadic).
- This check says nothing about whether the engine would find the bug: that is the run in `2026-12-09-recall-run-prereg.md`.

## What it means for the AI-guided part
The types that block 13 targets (interface{{}} output parameters, enums as slices, readers and nodes from other packages, variadics, receiver state) are exactly where rule-based generation stops and where a model could propose a harness body behind the v1.1 guards (compile, run, planted-defect check). This gives the AI layer a measurable first job: raise the reachable count from 7 of 20 with every guard in place.
Next steps: the pre-registered run on the 7 reachable targets; then, as separate experiments, one blocker class at a time (variadic and `interface{{}}` first; they block the most targets).
""".replace("{{}}", "{}")
os.makedirs(WT + "/docs/experiments", exist_ok=True)
open(WT + "/docs/experiments/2026-12-09-recall-static-check.md", "w").write(doc)

os.makedirs(WT + "/experiments/recall", exist_ok=True)
for f in ("prep.py", "ready.sh", "static_check.py"):
    shutil.copy(os.path.join(TMP, f), WT + "/experiments/recall/" + f)
shutil.copy(os.path.join(TMP, "static_check.tsv"), WT + "/docs/benchmarks/recall-static-check-2026-12-09.tsv")
print("reachable", len(reach), reach)
print(dict(blockers))
