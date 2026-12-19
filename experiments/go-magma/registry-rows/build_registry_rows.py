#!/usr/bin/env python3
"""Build candidates-registry.tsv and registry-extra.tsv from registry-seeds.tsv.

registry-seeds.tsv holds identifiers and our own labels only (registry id, repository, fix commit, class,
oracle, our target, hold state). Everything else is resolved here with git and the Go toolchain, the same
way `../build_candidates.py` (PR #169) does it; the helpers below are copied from it so that this
directory stands alone and does not depend on #169 being merged. The columns of candidates-registry.tsv
are the columns of #169's candidates.tsv, in the same order.

Resolved per row:
  vulnerable_parent  git rev-parse <fix>^1 (first parent for a merge commit)
  reach_marker       first changed line of the fix diff, in parent coordinates (non-test .go first)
  licence            SPDX id guessed from the LICENSE/COPYING file at the parent (read, never stored)
  fix_on_branch      the fix is an ancestor of the default branch of the clone
  fix_release_tag    lowest release tag (vX.Y.Z, no pre-release) that contains the fix, or none
  builds             compile-only `go build` at the parent; tests_typecheck: compile-only `go vet`
  eligibility        public-eligible / not-eligible (SELECTION-REGISTRY.md)
  duplicate_of       a #169 row with the same advisory/issue id or the same fix commit

Third-party trees are untrusted: only git, `go mod init/tidy`, `go build` and `go vet` run on them.
Never `go generate`, tests, harnesses, scripts or Makefiles.

Usage:
  build_registry_rows.py --cache DIR --scratch DIR [--p169 candidates.tsv] [--no-build] [--probe] [--only ID,ID]
Clones are created in --cache as bare blobless repositories (network: GitHub only) when missing.
"""
import argparse, csv, datetime, math, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CUTOFF = "2026-07-01"
COLS = ["id", "stratum", "source", "visibility", "module", "repo", "ref_ids", "fix_commit", "vulnerable_parent",
        "fix_date", "advisory_date", "post_cutoff_2026_06", "found_by", "class", "oracle", "trigger", "licence",
        "harness_at_vuln", "oss_fuzz_project", "reach_marker", "marker_in_test", "build_scope", "builds",
        "tests_typecheck", "fix_on_branch", "status", "reason", "split"]
EXTRA = ["id", "registry_id", "our_target", "eligibility", "eligibility_reason", "hold_requested",
         "registry_class", "registry_state", "public_evidence", "fix_release_tag", "duplicate_of",
         "shares_fix_with", "related_fixes", "os_dependence", "entry_point", "pure_entry", "note"]
OSS_FUZZ_YES = {"https://github.com/redis/go-redis"}   # SELECTION-REGISTRY.md: checked by directory name


def log(msg):
    print(f"{datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ} build_registry_rows: {msg}",
          file=sys.stderr, flush=True)


def run(cmd, cwd=None, env=None, timeout=900):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    return p.returncode, p.stdout, p.stderr


def git(repo, *args, **kw):
    return run(["git", "--git-dir", repo, *args], **kw)


def cache_repo(cache, url, since=""):
    m = re.match(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?$", url)
    path = os.path.join(cache, f"{m.group(1)}__{m.group(2)}.git")
    if not os.path.isdir(path):
        args = ["git", "clone", "-q", "--bare", "--filter=blob:none"] + ([f"--shallow-since={since}", "--single-branch"] if since else [])
        rc, _, err = run(args + [url, path], timeout=1800)
        log(f"ACT clone {url} rc={rc} {err.strip()[:120]}")
    return path


def spdx(text):
    t = re.sub(r"\s+", " ", text)
    if "Apache License" in t and "Version 2.0" in t: return "Apache-2.0"
    if "Mozilla Public License" in t and "2.0" in t: return "MPL-2.0"
    if "GNU LESSER GENERAL PUBLIC" in t: return "LGPL"
    if "GNU GENERAL PUBLIC" in t: return "GPL"
    if "Permission is hereby granted, free of charge" in t: return "MIT"
    if "Permission to use, copy, modify, and/or distribute" in t or "Permission to use, copy, modify, and distribute" in t: return "ISC"
    if "Redistribution and use in source and binary forms" in t:
        return "BSD-3-Clause" if ("endorse or promote" in t) else "BSD-2-Clause"
    if "This is free and unencumbered software" in t: return "Unlicense"
    return "unknown"


def licence(repo, rev, subdir=""):
    """Licence files at the repository root and, for a nested module, in the module directory."""
    found = []
    for d in {"", subdir}:
        _, out, _ = git(repo, "ls-tree", "--name-only", f"{rev}:{d}" if d else rev)
        for n in out.split():
            if re.match(r"(?i)^(licen[cs]e|copying)(\.\w+)?$", n):
                rc, txt, _ = git(repo, "show", f"{rev}:{d + '/' if d else ''}{n}")
                if rc == 0:
                    found.append(spdx(txt))
    return "+".join(sorted(set(found))) if found else "none-file"


def marker(repo, parent, fix, pkg="", hint=""):
    _, out, _ = git(repo, "diff", "-U0", "--no-renames", parent, fix, "--", "*.go")
    hunks, cur = [], None
    for line in out.splitlines():
        if line.startswith("--- "):
            cur = line[6:] if line.startswith("--- a/") else None
        elif line.startswith("@@") and cur:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? ", line)
            start = int(m.group(1)); cnt = int(m.group(2) or 1)
            hunks.append((cur, start if cnt else max(start, 1)))
    if not hunks:
        return "", "none"
    prod = [h for h in hunks if not h[0].endswith("_test.go") and "/testdata/" not in h[0]]
    if pkg:
        prod = [h for h in prod if os.path.dirname(h[0]) == pkg] or prod
    if hint:
        prod = [h for h in prod if hint in h[0]] or prod
    f, ln = (prod or hunks)[0]
    return f"{f}:{ln}", ("no" if prod else "yes")


def harness(root, pkgdir):
    """Count native Fuzz functions in the package directory of the exported tree (read-only scan)."""
    n = 0
    base = os.path.join(root, pkgdir) if pkgdir not in ("", ".") else root
    for dp, _, fs in os.walk(base):
        for f in fs:
            if f.endswith("_test.go"):
                n += len(re.findall(r"^func Fuzz[A-Za-z0-9_]*\(", open(os.path.join(dp, f), errors="replace").read(), re.M))
    if n:
        return f"native:{n}"
    for dp, _, fs in os.walk(root):
        for f in fs:
            if f.endswith(".go") and re.search(r"^func Fuzz\(data \[\]byte\) int", open(os.path.join(dp, f), errors="replace").read(), re.M):
                return "gofuzz"
    return "none"


def go_env(vendor, goos=""):
    env = dict(os.environ, CGO_ENABLED="0", GOTOOLCHAIN="local", GOWORK="off", GOFLAGS=f"-trimpath -mod={'vendor' if vendor else 'mod'}")
    env.pop("GOROOT", None)
    if goos:
        env["GOOS"] = goos
    env.setdefault("GOMODCACHE", os.path.expanduser("~/go/pkg/mod"))
    env["GOPATH"] = os.environ.get("GOMAGMA_GOPATH", os.path.abspath("tmp/gomagma-gopath"))
    return env


def nearest_mod_git(repo, rev, pkgdir):
    d = pkgdir if pkgdir not in ("", ".") else ""
    while True:
        if git(repo, "cat-file", "-e", f"{rev}:{d + '/' if d else ''}go.mod")[0] == 0:
            return d
        if not d:
            return None
        d = os.path.dirname(d)


def export(repo, row, parent, scratch, sub=""):
    dest = os.path.join(scratch, f"{row['id']}-{parent[:12]}")
    if not os.path.isdir(dest):
        part = dest + ".part"
        os.makedirs(part, exist_ok=True)
        p1 = subprocess.Popen(["git", "--git-dir", repo, "archive", parent] + ([sub] if sub else []), stdout=subprocess.PIPE)
        subprocess.run(["tar", "-x", "--exclude", ".gitmodules", "--exclude", ".claude", "--exclude", ".mcp.json", "-C", part], stdin=p1.stdout, check=True); p1.wait()
        os.rename(part, dest)
        log(f"ACT exported {parent[:12]} -> {dest}")
    return dest


def build(repo, row, parent, pkgdir, dest):
    moddir = nearest_mod_git(repo, parent, pkgdir)
    modinit = moddir is None
    if modinit:
        moddir = ""
        if not os.path.isfile(os.path.join(dest, "go.mod")):
            rc, _, err = run(["go", "mod", "init", row["module"]], cwd=dest, env=go_env(False, row.get("_goos", "")))
            if rc:
                return "fail-modinit:" + (err.strip().splitlines() or [str(rc)])[-1][:80], "-", "module"
            run(["go", "mod", "tidy", "-e"], cwd=dest, env=go_env(False, row.get("_goos", "")), timeout=1200)
    mroot = os.path.join(dest, moddir)
    rel = os.path.relpath(os.path.join(dest, pkgdir), mroot)
    vendor = os.path.isfile(os.path.join(mroot, "vendor", "modules.txt"))
    pkg = "./" + rel if rel != "." else "."
    rc, _, err = run(["go", "build", pkg], cwd=mroot, env=go_env(vendor, row.get("_goos", "")), timeout=1800)
    if rc and not vendor and "missing go.sum entry" in err:
        run(["go", "mod", "download"], cwd=mroot, env=go_env(False, row.get("_goos", "")), timeout=1200)
        rc, _, err = run(["go", "build", pkg], cwd=mroot, env=go_env(vendor, row.get("_goos", "")), timeout=1800)
    first = next((l for l in err.splitlines() if l.strip() and not l.startswith(("go: downloading", "go: finding"))), str(rc))
    b = ("ok" if rc == 0 else "fail:" + first.strip()[:90]) + ("-modinit" if modinit and rc == 0 else "")
    rc2, _, err2 = run(["go", "vet", pkg], cwd=mroot, env=go_env(vendor, row.get("_goos", "")), timeout=1800)
    t = "ok" if rc2 == 0 else ("typeerr" if re.search(r"(undefined|cannot use|not enough arguments|too many|syntax error|could not import|no required module|missing go.sum)", err2) else "vet-findings")
    log(f"ACT build {row['id']} {pkg} -> {b}; vet -> {t}")
    return b, t, "pkg"


def rel_tag_re(moddir):
    """Release tags of one module: vX.Y.Z at the root, moddir/vX.Y.Z for a nested module (no pre-releases)."""
    return re.compile("^" + (re.escape(moddir) + "/" if moddir else "") + r"v\d+\.\d+\.\d+$")


def release_tag(repo, fix, moddir=""):
    rx = rel_tag_re(moddir)
    _, out, _ = git(repo, "tag", "--contains", fix)
    tags = [t for t in out.split() if rx.match(t)]
    def key(t):
        v = re.search(r"v(\d+)\.(\d+)\.(\d+)$", t)
        return tuple(int(x) for x in v.groups())
    return sorted(tags, key=key)[0] if tags else "none"


def has_any_release(repo, moddir=""):
    rx = rel_tag_re(moddir)
    _, out, _ = git(repo, "tag", "--list")
    return any(rx.match(t) for t in out.split())


def p169_index(path):
    """Tokens that identify a defect in #169: advisory ids, owner/repo#N references, fix commits."""
    toks, fixes = {}, {}
    if not path or not os.path.exists(path):
        return toks, fixes
    for r in csv.DictReader(open(path), delimiter="\t"):
        for t in re.split(r"[,\s]+", r["ref_ids"]):
            if t:
                toks.setdefault(t.lower(), r["id"])
        if r["fix_commit"]:
            fixes[r["fix_commit"]] = r["id"]
    return toks, fixes


def row_tokens(ref_ids):
    return [t.lower() for t in re.split(r"[,\s]+", ref_ids) if t]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default=os.path.join(HERE, "registry-seeds.tsv"))
    ap.add_argument("--out", default=os.path.join(HERE, "candidates-registry.tsv"))
    ap.add_argument("--extra", default=os.path.join(HERE, "registry-extra.tsv"))
    ap.add_argument("--cache", default=os.environ.get("GOMAGMA_CACHE", os.path.abspath("tmp/gomagma-cache")))
    ap.add_argument("--scratch", default=os.environ.get("GOMAGMA_SCRATCH", os.path.abspath("tmp/gomagma-build")))
    ap.add_argument("--p169", help="candidates.tsv of PR #169 (duplicate detection)")
    ap.add_argument("--only")
    ap.add_argument("--no-build", action="store_true")
    ap.add_argument("--probe", action="store_true", help="print subject and marker per row, write nothing")
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True); os.makedirs(a.scratch, exist_ok=True)
    seeds = list(csv.DictReader(open(a.seeds), delimiter="\t"))
    only = set(a.only.split(",")) if a.only else None
    toks169, fixes169 = p169_index(a.p169)
    rows, extras = [], []
    for s in seeds:
        if only and s["id"] not in only:
            continue
        r = {c: "" for c in COLS}
        e = {c: "" for c in EXTRA}
        r.update(id=s["id"], stratum="input", source=s["source"], visibility="undecided", module=s["module"],
                 repo=s["repo"], ref_ids=s["ref_ids"], fix_commit=s["fix_commit"], found_by="corobix",
                 **{"class": s["class"]}, oracle=s["oracle"], trigger="input",
                 oss_fuzz_project="yes" if s["repo"].lower() in OSS_FUZZ_YES else "no", split="-")
        e.update(id=s["id"], registry_id=s["registry_id"], our_target=s["our_target"], hold_requested=s["hold_requested"],
                 registry_class=s["registry_class"], registry_state=s["registry_state"], public_evidence=s["public_evidence"],
                 related_fixes=s["related_fixes"], os_dependence=s["os_dependence"], entry_point=s["entry_point"],
                 pure_entry=s["pure_entry"], note=s["note"])
        repo = cache_repo(a.cache, s["repo"], s.get("clone_since", ""))
        fix = s["fix_commit"]
        if git(repo, "cat-file", "-e", f"{fix}^{{commit}}")[0] != 0:
            r.update(status="unresolved", reason="fix commit not found in the clone")
            e.update(eligibility="not-eligible", eligibility_reason="fix-unresolved")
            rows.append(r); extras.append(e); continue
        _, par, _ = git(repo, "rev-list", "--parents", "-n1", fix)
        ps = par.split()[1:]
        if not ps:
            r.update(status="unresolved", reason="no parent"); e.update(eligibility="not-eligible", eligibility_reason="fix-unresolved")
            rows.append(r); extras.append(e); continue
        parent = ps[0]
        r["vulnerable_parent"] = parent
        r["fix_date"] = git(repo, "show", "-s", "--format=%cs", fix)[1].strip()
        r["advisory_date"] = s["advisory_date"] or r["fix_date"]
        r["post_cutoff_2026_06"] = "yes" if r["fix_date"] >= CUTOFF else "no"
        mk, in_test = marker(repo, parent, fix, s["pkg"], s["marker_hint"])
        r["reach_marker"], r["marker_in_test"] = mk, in_test
        r["_goos"] = s.get("goos", "")
        pkgdir = s["pkg"] or (os.path.dirname(mk.split(":")[0]) if mk else "")
        if a.probe:
            subj = git(repo, "show", "-s", "--format=%s", fix)[1].strip()
            print(f"{s['id']}\t{s['registry_id']}\t{subj[:70]}\t{mk}", flush=True)
            continue
        moddir = nearest_mod_git(repo, parent, pkgdir) or ""
        r["licence"] = licence(repo, parent, moddir)
        dest = export(repo, r, parent, a.scratch, moddir)
        r["harness_at_vuln"] = harness(dest, pkgdir)
        on = git(repo, "merge-base", "--is-ancestor", fix, "HEAD")[0] == 0
        branch = git(repo, "symbolic-ref", "--short", "HEAD")[1].strip()
        r["fix_on_branch"] = ("yes:" if on else "no:") + branch
        tag = release_tag(repo, fix, moddir)
        e["fix_release_tag"] = tag
        if a.no_build:
            r["builds"], r["tests_typecheck"], r["build_scope"] = "not-run", "not-run", "pkg"
        else:
            r["builds"], r["tests_typecheck"], r["build_scope"] = build(repo, r, parent, pkgdir, dest)
        b = r["builds"]
        if not on:
            r.update(status="excluded", reason="fix-unmerged: fix commit is not on the default branch")
        elif in_test == "yes":
            r.update(status="excluded", reason="internal-entry-only: the fix changes only test code")
        elif b == "ok":
            r.update(status="feasible", reason="")
        elif b == "ok-modinit":
            r.update(status="feasible-modinit", reason="pre-module code: dependency versions are today's")
        elif b == "not-run":
            r.update(status="pending-build", reason="")
        else:
            r.update(status="infeasible-build", reason="vulnerable parent does not compile with the current toolchain: " + b)
        # duplicates with #169
        dup = fixes169.get(fix) or next((toks169[t] for t in row_tokens(s["ref_ids"]) if t in toks169), "")
        if dup:
            r.update(status="duplicate", reason=f"duplicate of {dup} (same advisory/issue id or fix commit); not counted")
            e["duplicate_of"] = dup
        # eligibility
        has_ev = bool(s["public_evidence"].strip())
        if e["hold_requested"] == "yes":
            elig, why = "not-eligible", "hold-requested"
        elif e["hold_requested"] not in ("no", "n/a-own-project"):
            elig, why = "not-eligible", "hold-unknown"
        elif not has_ev:
            elig, why = "not-eligible", "no-public-evidence"
        elif tag != "none":
            elig, why = "public-eligible", f"released in {tag}; public evidence; no hold"
        elif on and not has_any_release(repo, moddir):
            elig, why = "public-eligible", "no releases in the project; fix on the default branch; public evidence; no hold"
        else:
            elig, why = "not-eligible", "no-release-yet"
        e["eligibility"], e["eligibility_reason"] = elig, why
        rows.append(r); extras.append(e)
        log(f"row {s['id']} {r['status']} {elig}")
    if a.probe:
        return
    by = {}
    for r in rows:
        by.setdefault(r["fix_commit"], []).append(r["id"])
    for e, r in zip(extras, rows):
        e["shares_fix_with"] = ",".join(i for i in by[r["fix_commit"]] if i != r["id"])
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, COLS, delimiter="\t", lineterminator="\n", extrasaction="ignore")
        w.writeheader(); w.writerows(rows)
    with open(a.extra, "w", newline="") as f:
        w = csv.DictWriter(f, EXTRA, delimiter="\t", lineterminator="\n", extrasaction="ignore")
        w.writeheader(); w.writerows(extras)
    log(f"done: {len(rows)} rows")


if __name__ == "__main__":
    main()
