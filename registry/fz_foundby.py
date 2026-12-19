"""fz_foundby.py: the optional `found_by` object on a record, and the read-only backfill proposal.

found_by says WHICH target, harness and oracle found the defect, so target budgets can be set from data:
  {target_id, harness, oracle, tool, campaign, commit_under_test}
Every key is optional, every value a non-empty string; a value nobody knows is written "unknown", never
guessed. `check` warns (one count line, never an error) while active records lack it.

`fz.py found-by-proposal` reads the records and proposes found_by values for the active ones that lack
them. It writes a TSV and nothing else: it never edits a record and never reads crash bytes, only the
paths and text the records already carry. The proposal is applied by a human through a data PR.
"""
import glob, os, re, sys

KEYS = ("target_id", "harness", "oracle", "tool", "campaign", "commit_under_test")
UNKNOWN = "unknown"
# closed: the tools that find defects. "unknown" is always allowed.
TOOLS = ("native-fuzz", "crbx-fz vdiff", "learner", "review", "dast", "sast", "manual")

_FUZZ_FUNC = re.compile(r"\bFuzz[A-Z0-9_][A-Za-z0-9_]*")
_FUNC_SEG = re.compile(r"Fuzz[A-Z0-9_][A-Za-z0-9_]*$")
# keyword -> tool, checked in this order on title + notes (low-grade evidence, always quoted in the TSV)
_TOOL_WORDS = (
    (re.compile(r"\bvdiff\b", re.I), "crbx-fz vdiff"),
    (re.compile(r"\blearner\b", re.I), "learner"),
    (re.compile(r"\b(semgrep|gosec|codeql|sast)\b", re.I), "sast"),
)
HEADER = ("record_id", "proposed_target_id", "proposed_tool", "evidence", "confidence")


def found_by_errors(fid, fb):
    if not isinstance(fb, dict):
        return [f"{fid}: found_by must be an object"]
    errs = []
    extra = set(fb) - set(KEYS)
    if extra:
        errs.append(f"{fid}: found_by has unknown keys: {', '.join(sorted(extra))}")
    for k in KEYS:
        if k in fb and not (isinstance(fb[k], str) and fb[k].strip()):
            errs.append(f"{fid}: found_by.{k} must be a non-empty string (write \"{UNKNOWN}\" when not known)")
    t = fb.get("tool")
    if isinstance(t, str) and t.strip() and t != UNKNOWN and t not in TOOLS:
        errs.append(f"{fid}: found_by.tool must be one of {TOOLS} or \"{UNKNOWN}\", got {t!r}")
    return errs


def missing_warning(recs):
    """One warning line counting the active records without found_by (None when there are none)."""
    n = sum(1 for r in recs if r.get("disposition") == "active" and "found_by" not in r)
    if not n:
        return None
    return (f"{n} active record(s) have no found_by (which target/oracle found the defect); "
            f"see `fz.py found-by-proposal` and registry/README.md")


# ---- the proposal -------------------------------------------------------------------------------------

def load_targets(paths):
    """targets.conf files (`<go-package-path>|<FuzzFunc>|<fuzztime>`) -> {func: [(pkg, target_id)]}.
    target_id is the targets.d id: the package path with '/' as '-', then '__', then the function."""
    known = {}
    for p in paths:
        try:
            with open(p) as f:
                lines = f.read().splitlines()
        except OSError as e:
            print(f"found-by-proposal: cannot read {p}: {e}", file=sys.stderr)
            continue
        for ln in lines:
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            parts = ln.split("|")
            if len(parts) < 2 or not _FUNC_SEG.match(parts[1].strip()):
                continue
            pkg, fn = parts[0].strip(), parts[1].strip()
            tid = pkg.replace("/", "-") + "__" + fn
            if (pkg, tid) not in known.setdefault(fn, []):
                known[fn].append((pkg, tid))
    return known


def default_targets_paths(repo):
    out = sorted(glob.glob(os.path.join(repo, "bump-check", "*", "targets.conf")))
    base = os.environ.get("FZ_PROJ")
    if base:
        out.append(os.path.join(base, "keyorix", "scripts", "fuzzing", "targets.conf"))
    return [p for p in out if os.path.isfile(p)]


def _norm(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def crasher_shape(path):
    """crashers/<project>/[<pkgdir>/]<FuzzFunc>/<hash> -> (project, pkgdir or None, func) or None."""
    parts = path.split("/")
    for i, seg in enumerate(parts):
        if _FUNC_SEG.fullmatch(seg):
            project = parts[1] if parts[0] == "crashers" and i > 1 else None
            pkgdir = parts[i - 1] if parts[0] == "crashers" and i > 2 else None
            return project, pkgdir, seg
    return None


def resolve(func, module, pkgdir, known):
    """-> (target_id, how). Uses a targets.conf row when one matches; otherwise a free id built from the
    record's own module (same '/' -> '-' rule as a targets.d id), or 'unknown' when it has none."""
    cands = known.get(func, [])
    if pkgdir:
        hint = _norm(re.sub(r"^github\.com[_-]keyorixhq[_-]keyorix[_-]", "", pkgdir))
        hit = [c for c in cands if _norm(c[0]) == hint or hint.endswith("-" + _norm(c[0]))
               or _norm(c[0]).endswith("-" + hint)]
        if len(hit) == 1:
            return hit[0][1], f"targets.conf package {hit[0][0]} matches crasher dir {pkgdir}"
    if len(cands) == 1:
        return cands[0][1], f"only targets.conf row for {func}: {cands[0][0]}"
    if len(cands) > 1:
        return UNKNOWN + "__" + func, f"{func} is in {len(cands)} targets.conf packages and the record names none"
    lead = str(module).strip().replace("/", "-") if isinstance(module, str) and module.strip() else UNKNOWN
    return lead + "__" + func, f"{func} is in no readable targets.conf; id built from the record's module"


def _funcs_in(text):
    return _FUZZ_FUNC.findall(text or "")


def candidates(r):
    """-> list of (func, project, pkgdir, field, grade) in priority order; grade is 'high' or 'low'.
    high: repro.private_path or title names the Fuzz function (the brief's definition).
    low: only a referenced crasher dir names it, or (when no crasher dir does) the regression-test or notes text."""
    out, seen = [], set()

    def add(fn, project, pkgdir, field, grade):
        if (fn, grade) not in seen:
            seen.add((fn, grade))
            out.append((fn, project, pkgdir, field, grade))

    pp = (r.get("repro") or {}).get("private_path") or ""
    shape = crasher_shape(pp)
    for fn in _funcs_in(pp):
        add(fn, shape[0] if shape and shape[2] == fn else None, shape[1] if shape and shape[2] == fn else None,
            "repro.private_path", "high")
    for fn in _funcs_in(r.get("title")):
        add(fn, None, None, "title", "high")
    if out:
        return out
    for c in r.get("crashers") or []:
        s = crasher_shape(c) if isinstance(c, str) else None
        if s:
            add(s[2], s[0], s[1], "crashers[]", "low")
    if out:
        return out   # a notes mention is context (often a sibling target), only used when nothing else names one
    for fld, txt in (("repro.regression_test", (r.get("repro") or {}).get("regression_test")),
                     ("notes", r.get("notes"))):
        for fn in _funcs_in(txt if isinstance(txt, str) else ""):
            add(fn, None, None, fld, "low")
    return out


def infer_tool(r, cands):
    """-> (tool, evidence). native-fuzz only when a path/title/crasher dir names a Go Fuzz function."""
    src = r.get("source")
    if src in ("dast", "review"):
        return src, f"source={src}"
    text = f"{r.get('title') or ''}\n{r.get('notes') or ''}"
    for rx, tool in _TOOL_WORDS:
        m = rx.search(text)
        if m:
            return tool, f"text mentions '{m.group(0)}'"
    direct = [c for c in cands if c[3] in ("repro.private_path", "title", "crashers[]")]
    if direct:
        return "native-fuzz", f"{direct[0][3]} names Go fuzz function {direct[0][0]}"
    if src:
        return UNKNOWN, f"source={src} does not say which tool"
    return UNKNOWN, "no source and no tool evidence"


def proposal_rows(recs, known, only_active=True):
    rows = []
    for r in recs:
        if only_active and r.get("disposition") != "active":
            continue
        if "found_by" in r:
            continue
        fid = r["id"]
        cands = candidates(r)
        tool, tool_ev = infer_tool(r, cands)
        if not cands:
            rows.append((fid, UNKNOWN, tool, f"no Fuzz function in repro path, title, crasher dirs or notes; tool: {tool_ev}", "none"))
            continue
        for fn, project, pkgdir, field, grade in cands:
            tid, how = resolve(fn, r.get("module"), pkgdir, known)
            rows.append((fid, tid, tool, f"{field} names {fn}; {how}; record-level tool: {tool_ev}", grade))
    return rows


def summarize(rows):
    """Per-record best confidence, distinct high targets, and the targets with most credited records."""
    best, per_target = {}, {"high": {}, "low": {}}
    order = {"high": 2, "low": 1, "none": 0}
    for fid, tid, _tool, _ev, conf in rows:
        if order[conf] >= order.get(best.get(fid, "none"), 0):
            best[fid] = conf
        if conf in per_target and not tid.startswith(UNKNOWN + "__"):
            per_target[conf].setdefault(tid, set()).add(fid)
    n = {k: sum(1 for v in best.values() if v == k) for k in ("high", "low", "none")}
    ranked = sorted(per_target["high"].items(), key=lambda kv: (-len(kv[1]), kv[0]))
    ranked_all = {}
    for g in ("high", "low"):
        for tid, ids in per_target[g].items():
            ranked_all.setdefault(tid, set()).update(ids)
    top_all = sorted(ranked_all.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    return {"records": len(best), "high": n["high"], "low": n["low"], "none": n["none"],
            "distinct_high_targets": len(per_target["high"]),
            "top_high": [(t, len(v)) for t, v in ranked[:5]],
            "top_all": [(t, len(v)) for t, v in top_all[:5]]}


def tsv(rows):
    def cell(s):
        return re.sub(r"[\t\r\n]+", " ", str(s))
    lines = ["\t".join(HEADER)]
    lines += ["\t".join(cell(c) for c in row) for row in rows]
    return "\n".join(lines) + "\n"


def run(fz, a):
    recs = fz.load()
    paths = a.targets_conf or default_targets_paths(fz.REPO)
    known = load_targets(paths)
    print(f"found-by-proposal: {len(recs)} records, {sum(len(v) for v in known.values())} targets.conf rows "
          f"from {len(paths)} file(s)", file=sys.stderr)
    rows = proposal_rows(recs, known, only_active=not a.all)
    text = tsv(rows)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text)
        print(f"found-by-proposal: wrote {len(rows)} rows to {a.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    s = summarize(rows)
    print(f"found-by-proposal: {s['records']} records: high {s['high']}, low {s['low']}, no evidence {s['none']}; "
          f"{s['distinct_high_targets']} distinct high-confidence targets", file=sys.stderr)
    print("found-by-proposal: top by credited records (high only): "
          + ", ".join(f"{t} ({n})" for t, n in s["top_high"]), file=sys.stderr)
    print("found-by-proposal: top by credited records (high+low): "
          + ", ".join(f"{t} ({n})" for t, n in s["top_all"]), file=sys.stderr)
    return 0
