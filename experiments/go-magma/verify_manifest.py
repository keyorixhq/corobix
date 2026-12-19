#!/usr/bin/env python3
"""Re-check every resolved row of candidates.tsv independently of the run that wrote it.

Per row with a vulnerable parent:
  hash     the fix commit exists in the cache and is a full 40-char hash
  parent   `git rev-parse <fix>^1` equals vulnerable_parent, and the parent's tree resolves
  licence  the SPDX id recomputed from the LICENSE file at the parent equals the licence column
  branch   the fix is an ancestor of the default branch (or the branch named in seeds.tsv), freshly
           fetched with --shallow-since (skipped with --offline, then reported as `cached`)
  marker   the reach-marker file exists at the parent and has at least that many lines
Prints one line per row and a summary; exits 1 if any check fails.
Runs only git. Usage: verify_manifest.py [--cache DIR] [--offline] [--feasible-only]
"""
import argparse, csv, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_candidates as bc  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=os.path.join(HERE, "candidates.tsv"))
    ap.add_argument("--seeds", default=os.path.join(HERE, "seeds.tsv"))
    ap.add_argument("--cache", default=os.environ.get("GOMAGMA_CACHE", os.path.abspath("tmp/gomagma-cache")))
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--feasible-only", action="store_true")
    a = ap.parse_args()
    seeds = {s["id"]: s for s in csv.DictReader(open(a.seeds), delimiter="\t")}
    rows = list(csv.DictReader(open(a.manifest), delimiter="\t"))
    bad = checked = 0
    branches = {}
    for r in rows:
        if not r["vulnerable_parent"] or (a.feasible_only and not r["status"].startswith("feasible")):
            continue
        checked += 1
        fails = []
        repo = bc.cache_repo(a.cache, r["repo"])
        fix, par = r["fix_commit"], r["vulnerable_parent"]
        if len(fix) != 40 or bc.git(repo, "cat-file", "-e", f"{fix}^{{commit}}")[0]:
            fails.append("hash")
        got = bc.git(repo, "rev-parse", "-q", "--verify", f"{fix}^1")[1].strip()
        tree = bc.git(repo, "rev-parse", "-q", "--verify", f"{par}^{{tree}}")[1].strip()
        if got != par or not tree:
            fails.append(f"parent({got[:12]})")
        if r["module"] != "std":
            lic = bc.licence(repo, par)
            if lic != r["licence"]:
                fails.append(f"licence({lic})")
        if a.offline:
            br = "cached:" + r["fix_on_branch"]
            if not r["fix_on_branch"].startswith("yes"):
                fails.append("branch")
        else:
            b = seeds.get(r["id"], {}).get("branch") or branches.get(r["repo"]) or bc.default_branch(r["repo"])
            branches.setdefault(r["repo"], b)
            br = bc.on_branch(repo, r["repo"], fix, b, r["fix_date"])
            if not br.startswith("yes"):
                fails.append(f"branch({br})")
        mfile, _, mline = r["reach_marker"].partition(":")
        rc, blob, _ = bc.git(repo, "show", f"{par}:{mfile}")
        if rc or not mline.isdigit() or blob.count("\n") + 1 < int(mline):
            fails.append("marker")
        bad += bool(fails)
        print(f"{r['id']}\t{'FAIL ' + ','.join(fails) if fails else 'ok'}\tparent={par}\ttree={tree}\t"
              f"licence={r['licence']}\tbranch={br}\tstatus={r['status']}")
    print(f"verified {checked} rows, {bad} failed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
