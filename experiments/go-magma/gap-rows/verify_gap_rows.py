#!/usr/bin/env python3
"""Verify the GO-MAGMA-3 gap rows (stdlib only; reads git, runs nothing from any third-party tree).

Checks
  1. gap-candidates.tsv header == PR #169 candidates.tsv header (read from git); gap-extra.tsv header is the fixed extra schema
  2. ids unique, same id set in both files, every id has a class_gap 1-8 and a valid oracle_needed / oracle_effort
  3. no overlap with PR #169 or GO-MAGMA-2: id, fix_commit, or any ref_id (a row marked `duplicate` must name duplicate_of)
  4. fix_commit and vulnerable_parent are 40-hex, resolve in the cache and parent == fix^1 (--cache; skipped only with --no-resolve)
  5. status/class/oracle values come from #169's vocabulary, post_cutoff_2026_06 matches advisory_date vs 2026-07-01
  6. the quota table is recomputed from the TSV (found / usable per class, cap 10) and printed
  7. no long hex or base64 blobs in the committed files (40-hex commit ids and 64-hex sha256 are allowed)

Usage: verify_gap_rows.py [--dir DIR] [--cache DIR] [--no-resolve] [--base-169 REF] [--base-gm2 REF] [--selftest]
Exit status 0 = all checks pass.
"""
import argparse, csv, datetime, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EXTRA = ["id", "class_gap", "oracle_needed", "oracle_effort", "duplicate_of", "fix_year", "std_row", "note"]
QUOTA = {"1": 8, "2": 8, "3": 8, "4": 8, "5": 6, "6": 6, "7": 5, "8": 5}
NAMES = {"1": "round-trip/idempotence", "2": "differential", "3": "crypto test-vector", "4": "injection sinks",
         "5": "races/atomicity", "6": "arith/conversion", "7": "time/expiry/replay", "8": "fail-open/error mapping"}
CAP = 10
ORACLE_NEEDED = {"crash", "round-trip", "differential", "property", "test-vector"}
CLASS169 = {"panic", "resource", "arith", "differential", "logic", "leak", "deadlock", "race", "other"}
ORACLE169 = {"panic", "timeout", "oom", "leak", "deadlock", "property", "differential"}
STATUS_OK = {"feasible", "feasible-toolchain", "feasible-modinit"}
STATUS_ALL = STATUS_OK | {"reserve", "excluded", "infeasible-build", "duplicate", "unresolved"}
CUTOFF = "2026-07-01"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
errors = []


def err(msg):
    errors.append(msg)
    print("FAIL: " + msg)


def show(ref, path):
    p = subprocess.run(["git", "show", f"{ref}:{path}"], capture_output=True, text=True, errors="replace")
    return p.stdout if p.returncode == 0 else None


def tsv(text):
    return list(csv.DictReader(text.splitlines(), delimiter="\t")), text.splitlines()[0].split("\t")


def keys_of(rows):
    ks = {}
    for r in rows:
        for k in [r.get("id", ""), r.get("fix_commit", "")] + r.get("ref_ids", "").split(","):
            if k:
                ks.setdefault(k.lower(), r["id"])
    return ks


def repo_path(cache, module_repo, std):
    if std:
        return os.path.join(cache, "golang__go.branch.git")
    m = re.match(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?$", module_repo)
    return os.path.join(cache, f"{m.group(1)}__{m.group(2)}.git")


def run(d, a):
    cand_p, extra_p = os.path.join(d, "gap-candidates.tsv"), os.path.join(d, "gap-extra.tsv")
    cands, header = tsv(open(cand_p).read())
    extras, eheader = tsv(open(extra_p).read())

    # 1 schema
    h169 = show(a.base_169, "experiments/go-magma/candidates.tsv")
    if h169 is None:
        err(f"cannot read #169 candidates.tsv from {a.base_169}")
        rows169, want = [], header
    else:
        rows169, want = tsv(h169)
    if header != want:
        err(f"gap-candidates.tsv header differs from #169 ({len(header)} vs {len(want)} columns)")
    if eheader != EXTRA:
        err(f"gap-extra.tsv header is {eheader}, expected {EXTRA}")
    print(f"check 1 schema: {len(header)} columns equal #169; extra columns {len(EXTRA)}")

    # 2 ids
    ids = [r["id"] for r in cands]
    for i in sorted({x for x in ids if ids.count(x) > 1}):
        err(f"duplicate id in gap-candidates.tsv: {i}")
    eids = [r["id"] for r in extras]
    for i in sorted({x for x in eids if eids.count(x) > 1}):
        err(f"duplicate id in gap-extra.tsv: {i}")
    if set(ids) != set(eids):
        err(f"id sets differ between files: {sorted(set(ids) ^ set(eids))[:5]}")
    ex = {r["id"]: r for r in extras}
    for r in cands:
        x = ex.get(r["id"])
        if not x:
            continue
        if x["class_gap"] not in QUOTA:
            err(f"{r['id']}: class_gap {x['class_gap']!r} not in 1-8")
        if x["oracle_needed"] not in ORACLE_NEEDED:
            err(f"{r['id']}: oracle_needed {x['oracle_needed']!r}")
        if x["oracle_effort"] not in ("S", "M", "L"):
            err(f"{r['id']}: oracle_effort {x['oracle_effort']!r}")
    print(f"check 2 ids: {len(set(ids))} distinct ids in {len(ids)} rows, extra file keyed by the same set")

    # 3 overlap with #169 and GO-MAGMA-2
    other = {}
    for tag, text in (("#169", h169), ("GO-MAGMA-2", show(a.base_gm2, "experiments/go-magma/registry-rows/candidates-registry.tsv"))):
        if text is None:
            err(f"cannot read {tag} candidates from git")
            continue
        for k, v in keys_of(tsv(text)[0]).items():
            other.setdefault(k, f"{tag}:{v}")
    seen = {}
    for r in cands:
        mine = [r["id"], r["fix_commit"]] + [k for k in r["ref_ids"].split(",") if k]
        hit = next((other[k.lower()] for k in mine if k.lower() in other), None)
        if hit and r["status"] != "duplicate":
            err(f"{r['id']} overlaps {hit}")
        if r["status"] == "duplicate" and not ex.get(r["id"], {}).get("duplicate_of"):
            err(f"{r['id']}: status duplicate without duplicate_of")
        for k in mine[1:]:
            if k.lower() in seen and seen[k.lower()] != r["id"] and r["status"] != "duplicate":
                err(f"{r['id']} shares {k} with {seen[k.lower()]}")
            seen.setdefault(k.lower(), r["id"])
    print(f"check 3 overlap: {len(other)} keys from #169 and GO-MAGMA-2 compared")

    # 4 hashes
    resolved = 0
    for r in cands:
        for col in ("fix_commit", "vulnerable_parent"):
            if not HEX40.match(r[col]):
                err(f"{r['id']}: {col} is not a 40-hex hash")
        if a.no_resolve or not HEX40.match(r["fix_commit"]):
            continue
        rp = repo_path(a.cache, r["repo"], r["module"] == "std")
        if not os.path.isdir(rp):
            err(f"{r['id']}: no cached repo {rp}")
            continue
        p = subprocess.run(["git", "--git-dir", rp, "rev-parse", "--verify", "-q", r["fix_commit"] + "^1"], capture_output=True, text=True)
        c = subprocess.run(["git", "--git-dir", rp, "cat-file", "-e", r["fix_commit"] + "^{commit}"], capture_output=True)
        if c.returncode:
            err(f"{r['id']}: fix_commit does not resolve in {os.path.basename(rp)}")
        elif p.stdout.strip() != r["vulnerable_parent"]:
            err(f"{r['id']}: vulnerable_parent is not fix^1")
        else:
            resolved += 1
    print(f"check 4 hashes: {resolved} fix/parent pairs resolved with git" if not a.no_resolve else "check 4 hashes: format only (--no-resolve)")

    # 5 vocabulary
    for r in cands:
        if r["status"] not in STATUS_ALL:
            err(f"{r['id']}: status {r['status']!r}")
        if r["class"] not in CLASS169:
            err(f"{r['id']}: class {r['class']!r} not in #169 vocabulary")
        if r["oracle"] not in ORACLE169:
            err(f"{r['id']}: oracle {r['oracle']!r} not in #169 vocabulary")
        if r["visibility"] != "undecided":
            err(f"{r['id']}: visibility must be undecided")
        want_post = "yes" if (r["advisory_date"] or r["fix_date"]) >= CUTOFF else "no"
        if r["post_cutoff_2026_06"] != want_post:
            err(f"{r['id']}: post_cutoff_2026_06 {r['post_cutoff_2026_06']} but dates say {want_post}")
        if r["status"] in STATUS_OK | {"reserve"} and not r["reach_marker"]:
            err(f"{r['id']}: usable row without reach_marker")
        try:
            datetime.date.fromisoformat(r["fix_date"])
        except ValueError:
            err(f"{r['id']}: fix_date {r['fix_date']!r}")
    print("check 5 vocabulary: status/class/oracle/visibility/cutoff flag")

    # 6 quota table
    found = {k: 0 for k in QUOTA}; usable = {k: 0 for k in QUOTA}; std = {k: 0 for k in QUOTA}
    for r in cands:
        k = ex.get(r["id"], {}).get("class_gap")
        if k not in QUOTA:
            continue
        found[k] += 1
        if r["status"] in STATUS_OK:
            usable[k] += 1
            std[k] += r["module"] == "std"
    print("check 6 quota table (recomputed from the TSV):")
    print("  class                          quota found usable std  note")
    for k in sorted(QUOTA):
        note = "short by %d" % (QUOTA[k] - usable[k]) if usable[k] < QUOTA[k] else "quota met"
        if usable[k] > CAP:
            err(f"class {k}: {usable[k]} usable rows exceed the cap {CAP}")
        print(f"  {k} {NAMES[k]:<28} {QUOTA[k]:>5} {found[k]:>5} {usable[k]:>6} {std[k]:>3}  {note}")
    print(f"  total                          {sum(QUOTA.values()):>5} {sum(found.values()):>5} {sum(usable.values()):>6} {sum(std.values()):>3}")

    # 7 blobs
    n = 0
    for fn in sorted(os.listdir(d)):
        p = os.path.join(d, fn)
        if not os.path.isfile(p) or fn.endswith((".log", ".pyc")):
            continue
        for ln, line in enumerate(open(p, errors="replace"), 1):
            for m in re.finditer(r"[0-9a-fA-F]{41,}", line):
                if len(m.group()) != 64 or "sha256" not in line.lower():
                    err(f"{fn}:{ln}: long hex run ({len(m.group())} chars)")
            for m in re.finditer(r"[A-Za-z0-9+/=]{80,}", line):
                err(f"{fn}:{ln}: long base64-like run ({len(m.group())} chars)")
        n += 1
    print(f"check 7 blobs: {n} files scanned")


def selftest(a):
    """Red test: plant a violation in a temp copy and require the verifier to fail on it."""
    tmp = tempfile.mkdtemp(prefix="gapverify-", dir=os.environ.get("TMPDIR") or None)
    for fn in os.listdir(a.dir):
        if fn.endswith((".tsv", ".md")):
            shutil.copy(os.path.join(a.dir, fn), tmp)
    p = os.path.join(tmp, "gap-candidates.tsv")
    lines = open(p).read().splitlines()
    lines.append(lines[1])  # same row again: a duplicate id
    open(p, "w").write("\n".join(lines) + "\n")
    print(f"selftest: planted a duplicate of {lines[1].split(chr(9))[0]} in a copy ({tmp})")
    global errors
    errors = []
    sys.stdout.flush()
    run(tmp, argparse.Namespace(**{**vars(a), "no_resolve": True}))
    hit = any(e.startswith("duplicate id in gap-candidates.tsv") for e in errors)
    print("selftest: " + ("RED as expected (duplicate id detected)" if hit else "NOT DETECTED"))
    return 0 if hit else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=HERE)
    ap.add_argument("--cache", default=os.environ.get("GOMAGMA_CACHE", "tmp/gomagma-cache"))
    ap.add_argument("--no-resolve", action="store_true")
    ap.add_argument("--base-169", default="origin/go-magma-1/manifest")
    ap.add_argument("--base-gm2", default="origin/go-magma-2/registry-rows")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest(a))
    run(a.dir, a)
    print("RESULT: " + ("PASS" if not errors else f"FAIL ({len(errors)} problems)"))
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
