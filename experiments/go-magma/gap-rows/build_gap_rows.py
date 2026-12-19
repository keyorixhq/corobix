#!/usr/bin/env python3
"""Build gap-candidates.tsv and gap-extra.tsv for the GO-MAGMA-3 gap rows from gap-seeds.tsv.

gap-seeds.tsv holds identifiers and our labels only. Everything else is resolved with git, the Go vulnerability
database JSON (vuln.go.dev, aliases and published date) and the Go toolchain:

  vulnerable_parent   git rev-parse <fix>^1
  reach_marker        first changed line of the fix diff in vulnerable-parent coordinates (non-test .go first)
  licence             SPDX id guessed from the LICENSE file at the parent (text is read, never stored)
  fix_on_branch       the fix commit is an ancestor of the default branch
  builds              compile-only `go build` at the parent (CGO_ENABLED=0, GOTOOLCHAIN=local); std rows are
                      feasible-toolchain as in PR #169 (the toolchain itself cannot be built here)
  duplicate_of        fix hash or GO/GHSA/CVE id already in PR #169, GO-MAGMA-2 or an earlier row (known-keys.tsv)

Third-party trees are untrusted data: only git, `go mod init/tidy -e`, `go build` and `go vet` run on them, in scratch
copies; never go generate, tests, scripts or Makefiles. No fuzzing, no harness, nothing from the trees is executed.

Usage:
  build_gap_rows.py [--cache DIR] [--scratch DIR] [--only ID,ID] [--probe] [--no-build]
Defaults: cache = $GOMAGMA_CACHE or ./tmp/gomagma-cache, scratch = $GOMAGMA_SCRATCH or ./tmp/gomagma-build.
--probe prints fix subject, changed files and diffstat per row (to label class and oracle) and writes nothing.
"""
import argparse, csv, datetime, json, os, re, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CUTOFF = "2026-07-01"   # post_cutoff_2026_06: advisory date (or fix date when there is no advisory) after June 2026
COLS = ["id", "stratum", "source", "visibility", "module", "repo", "ref_ids", "fix_commit", "vulnerable_parent",
        "fix_date", "advisory_date", "post_cutoff_2026_06", "found_by", "class", "oracle", "trigger", "licence",
        "harness_at_vuln", "oss_fuzz_project", "reach_marker", "marker_in_test", "build_scope", "builds",
        "tests_typecheck", "fix_on_branch", "status", "reason", "split"]
EXTRA = ["id", "class_gap", "oracle_needed", "oracle_effort", "duplicate_of", "fix_year", "std_row", "note"]
# class_gap -> #169 vocabulary (README.md "Class mapping"); no new value is added
CLASS169 = {"1": "logic", "2": "differential", "3": "logic", "4": "logic", "5": "race", "6": "arith", "7": "logic", "8": "logic"}
ORACLE169 = {"crash": "panic", "round-trip": "property", "differential": "differential", "property": "property",
             "test-vector": "property"}
LOG = None


def log(msg):
    line = f"{datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ} build_gap_rows: {msg}"
    print(line, file=sys.stderr, flush=True)
    if LOG:
        LOG.write(line + "\n"); LOG.flush()


def run(cmd, cwd=None, env=None, timeout=900):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    return p.returncode, p.stdout, p.stderr


def git(repo, *args, **kw):
    return run(["git", "--git-dir", repo, *args], **kw)


def cache_repo(cache, url):
    m = re.match(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?$", url)
    path = os.path.join(cache, f"{m.group(1)}__{m.group(2)}.git")
    if not os.path.isdir(path):
        run(["git", "init", "-q", "--bare", "--template=", path])
        git(path, "config", "remote.origin.url", url)   # promisor remote so a blobless repo can fetch blobs lazily
        if url.endswith("/golang/go"):
            git(path, "config", "remote.origin.promisor", "true")
            git(path, "config", "remote.origin.partialclonefilter", "blob:none")
            git(path, "config", "extensions.partialClone", "origin")
            git(path, "config", "core.repositoryformatversion", "1")
        log(f"ACT init cache {path}")
    return path


def complete(repo, sha, blobless):
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1")
    rc, out, _ = git(repo, "rev-list", "--objects", "--missing=print", "--no-walk", sha, f"{sha}^1", env=env)
    if rc != 0:
        return False
    missing = [l for l in out.splitlines() if l.startswith("?")]
    return not missing or blobless   # blobless: blobs are fetched on demand


def fetch(repo, url, sha, blobless):
    if complete(repo, sha, blobless):
        return True
    args = ["fetch", "-q", "--depth", "2"] + (["--filter=blob:none"] if blobless else []) + [url, sha]
    for _ in range(3):
        rc, _, err = git(repo, *args, timeout=1800)
        if rc == 0 or "shallow file has changed" not in err:
            break
        time.sleep(5)
    if rc:
        log(f"ERROR fetch {url} {sha}: {err.strip()[:200]}")
        return False
    log(f"ACT fetched {url} {sha[:12]}")
    return True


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


def licence(repo, rev):
    _, out, _ = git(repo, "ls-tree", "--name-only", rev)
    names = [n for n in out.split() if re.match(r"(?i)^(licen[cs]e|copying)(\.\w+)?$", n)]
    found = []
    for n in names:
        rc, txt, _ = git(repo, "show", f"{rev}:{n}")
        if rc == 0:
            found.append(spdx(txt))
    return "+".join(sorted(set(found))) if found else "none-file"


def hunks(repo, parent, fix):
    _, out, _ = git(repo, "diff", "-U0", "--no-renames", parent, fix, "--", "*.go")
    res, cur = [], None
    for line in out.splitlines():
        if line.startswith("--- "):
            cur = line[6:] if line.startswith("--- a/") else None
        elif line.startswith("@@") and cur:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? ", line)
            start = int(m.group(1)); cnt = int(m.group(2) or 1)
            res.append((cur, start if cnt else max(start, 1)))
    return res


def marker(repo, parent, fix, pkg=""):
    hs = hunks(repo, parent, fix)
    if not hs:
        return "", "none"
    prod = [h for h in hs if not h[0].endswith("_test.go") and "/testdata/" not in h[0]]
    if pkg:
        prod = [h for h in prod if os.path.dirname(h[0]) == pkg] or prod
    f, ln = (prod or hs)[0]
    return f"{f}:{ln}", ("no" if prod else "yes")


def harness(repo, rev, pkgdir):
    spec = f"{pkgdir}/*_test.go" if pkgdir not in ("", ".") else "*_test.go"
    _, out, _ = git(repo, "grep", "-c", "-E", r"^func Fuzz[A-Za-z0-9_]*\(", rev, "--", spec)
    n = sum(int(l.rsplit(":", 1)[1]) for l in out.splitlines() if ":" in l)
    if n:
        return f"native:{n}"
    _, out, _ = git(repo, "grep", "-l", "-E", r"^func Fuzz\(data \[\]byte\) int", rev, "--", "*.go")
    return "gofuzz" if out.strip() else "none"


def default_branch(url):
    rc, out, _ = run(["git", "ls-remote", "--symref", url, "HEAD"], timeout=120)
    m = re.search(r"ref: refs/heads/(\S+)\s+HEAD", out)
    return m.group(1) if m else ""


def on_branch(repo, url, fix, branch, fix_date):
    if not branch:
        return "unknown:no-default-branch"
    since = (datetime.date.fromisoformat(fix_date) - datetime.timedelta(days=60)).isoformat()
    ref = f"refs/gm/branch/{branch}"
    repo = repo[:-4] + ".branch.git"   # commit-only history, kept apart so the object cache never holds bare commits
    if not os.path.isdir(repo):
        run(["git", "init", "-q", "--bare", "--template=", repo])
    for deep in ([f"--shallow-since={since}"], ["--unshallow"]):
        if deep == ["--unshallow"] and not os.path.exists(os.path.join(repo, "shallow")):
            break
        rc, _, _ = git(repo, "fetch", "-q", "--filter=tree:0", *deep, url, f"+refs/heads/{branch}:{ref}", timeout=3600)
        if rc:
            return f"unknown:fetch-{branch}"
        if git(repo, "merge-base", "--is-ancestor", fix, ref)[0] == 0:
            return f"yes:{branch}"
    return f"no:{branch}"


def on_release(repo, url, fix, tag, fix_date):
    """fix is on a backport branch only: accept it when it is an ancestor of the named release tag (rule 1, released version)."""
    since = (datetime.date.fromisoformat(fix_date) - datetime.timedelta(days=60)).isoformat()
    repo = repo[:-4] + ".branch.git"
    ref = f"refs/gm/tag-{tag}"
    if git(repo, "rev-parse", "--verify", "-q", ref)[0] != 0:
        rc, _, _ = git(repo, "fetch", "-q", "--filter=tree:0", f"--shallow-since={since}", url, f"+refs/tags/{tag}:{ref}", timeout=3600)
        if rc:
            return f"unknown:fetch-tag-{tag}"
    return f"yes:tag-{tag}" if git(repo, "merge-base", "--is-ancestor", fix, ref)[0] == 0 else f"no:tag-{tag}"


def go_env(vendor):
    env = dict(os.environ, CGO_ENABLED="0", GOTOOLCHAIN="local", GOWORK="off",
               GOFLAGS=f"-trimpath -mod={'vendor' if vendor else 'mod'}")
    env.pop("GOROOT", None)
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


def module_path(repo, rev, moddir):
    rc, txt, _ = git(repo, "show", f"{rev}:{moddir + '/' if moddir else ''}go.mod")
    m = re.search(r"^module\s+(\S+)", txt, re.M) if rc == 0 else None
    return m.group(1).strip('"') if m else ""


def build(repo, rid, module, parent, pkgdir, scratch):
    dest = os.path.join(scratch, f"{rid}-{parent[:12]}")
    if not os.path.isdir(dest):
        part = dest + ".part"
        os.makedirs(part, exist_ok=True)
        p1 = subprocess.Popen(["git", "--git-dir", repo, "archive", parent], stdout=subprocess.PIPE)
        skip = [a for n in (".gitmodules", ".vscode", ".idea", ".claude", ".github", ".devcontainer", ".gitattributes")
                for a in ("--exclude", n)]   # editor/CI config is not needed to compile and some paths are protected
        t = subprocess.run(["tar", "-x", *skip, "-C", part], stdin=p1.stdout, capture_output=True); p1.wait()
        if t.returncode:
            log(f"ERROR export {rid} {parent[:12]}: {t.stderr.decode(errors='replace').strip()[:120]}")
            return "fail-export", "-"
        os.rename(part, dest)
        log(f"ACT exported {parent[:12]} -> {dest}")
    moddir = nearest_mod_git(repo, parent, pkgdir)
    modinit = moddir is None
    if modinit:
        moddir = ""
        if not os.path.isfile(os.path.join(dest, "go.mod")):
            rc, _, err = run(["go", "mod", "init", module], cwd=dest, env=go_env(False))
            if rc:
                return "fail-modinit:" + (err.strip().splitlines()[-1][:80] if err.strip() else str(rc)), "-"
            run(["go", "mod", "tidy", "-e"], cwd=dest, env=go_env(False), timeout=1200)
    mroot = os.path.join(dest, moddir)
    rel = os.path.relpath(os.path.join(dest, pkgdir), mroot)
    vendor = os.path.isfile(os.path.join(mroot, "vendor", "modules.txt"))
    pkg = "./" + rel if rel != "." else "."
    rc, _, err = run(["go", "build", pkg], cwd=mroot, env=go_env(vendor), timeout=1800)
    if rc and not vendor and "missing go.sum entry" in err:
        run(["go", "mod", "download"], cwd=mroot, env=go_env(False), timeout=1200)
        rc, _, err = run(["go", "build", pkg], cwd=mroot, env=go_env(vendor), timeout=1800)
    first = next((l for l in err.splitlines() if l.strip() and "nice(5)" not in l and not l.startswith(("go: downloading", "go: finding"))), str(rc))
    b = ("ok" if rc == 0 else "fail:" + first.strip()[:90]) + ("-modinit" if modinit and rc == 0 else "")
    if modinit and rc:
        b = "fail-modinit:" + first.strip()[:80]
    rc2, _, err2 = run(["go", "vet", pkg], cwd=mroot, env=go_env(vendor), timeout=1800)
    t = "ok" if rc2 == 0 else ("typeerr" if re.search(r"(undefined|cannot use|not enough arguments|too many|syntax error|could not import|no required module|missing go.sum)", err2) else "vet-findings")
    log(f"ACT build {rid} {pkg} -> {b}; vet -> {t}")
    return b, t


def osv(go_id):
    """aliases and published date of a Go vulndb entry (vuln.go.dev)."""
    try:
        with urllib.request.urlopen(f"https://vuln.go.dev/ID/{go_id}.json", timeout=60) as r:
            j = json.load(r)
    except Exception as e:  # network or missing: recorded, not guessed
        log(f"ERROR osv {go_id}: {e}")
        return [], ""
    return j.get("aliases", []), (j.get("published") or "")[:10]


def known_keys():
    keys = {}
    with open(os.path.join(HERE, "known-keys.tsv")) as f:
        for r in csv.DictReader(f, delimiter="\t"):
            keys.setdefault(r["key"].lower(), r["where"])
    return keys


def main():
    global LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=os.environ.get("GOMAGMA_CACHE", "tmp/gomagma-cache"))
    ap.add_argument("--scratch", default=os.environ.get("GOMAGMA_SCRATCH", "tmp/gomagma-build"))
    ap.add_argument("--only", default="")
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--no-build", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True); os.makedirs(a.scratch, exist_ok=True)
    if not a.probe:
        LOG = open(os.path.join(HERE, "build.log"), "a")
    only = set(filter(None, a.only.split(",")))
    seeds = list(csv.DictReader(open(os.path.join(HERE, "gap-seeds.tsv")), delimiter="\t"))
    known = known_keys()
    seen = {}   # key -> row id, for duplicates inside this directory
    rows, extras, excluded = [], [], []
    branches = {}
    for s in seeds:
        rid = s["id"]
        if only and rid not in only:
            continue
        std = s["module"] == "std"
        repo_url = s["repo"]
        sha = s["fix_commit"]
        if std:
            # golang/go is kept as one treeless promisor cache (refs/gm/master); abbreviated hashes are expanded there
            repo = os.path.join(a.cache, "golang__go.branch.git")
            ok = git(repo, "cat-file", "-e", sha + "^{commit}")[0] == 0
        else:
            repo = cache_repo(a.cache, repo_url)
            ok = fetch(repo, repo_url, sha, blobless=False)
        if not ok:
            excluded.append((rid, s["ref_ids"], "unresolved: fix commit not fetchable")); continue
        rc, full, _ = git(repo, "rev-parse", "--verify", sha + "^{commit}")
        rc2, parent, _ = git(repo, "rev-parse", "--verify", sha + "^1")
        if rc or rc2:
            excluded.append((rid, s["ref_ids"], "unresolved: parent not resolvable")); continue
        full, parent = full.strip(), parent.strip()
        _, meta, _ = git(repo, "log", "-1", "--format=%cs%n%s%n%b", full)
        fix_date, subject = meta.splitlines()[0], meta.splitlines()[1]
        body = "\n".join(meta.splitlines()[2:])
        if a.probe:
            hs = hunks(repo, parent, full)
            files = sorted({h[0] for h in hs})
            print(f"{rid} {full[:10]} {fix_date} {subject[:90]}\n    files: {' '.join(files)[:200]}")
            print("    " + " | ".join(l.strip() for l in body.splitlines() if l.strip())[:230])
            continue
        ids = [x for x in s["ref_ids"].split(",") if x]
        adv = ""
        if s["source"] == "vulndb":
            for gid in [x for x in ids if x.startswith("GO-")]:
                al, pub = osv(gid)
                ids += [x for x in al if x not in ids]; adv = adv or pub
        for m in re.finditer(r"(?:Fixes|Updates|Closes)\s+(?:golang/go)?#(\d+)", body):
            ref = f"golang/go#{m.group(1)}"
            if std and ref not in ids:
                ids.append(ref)
        pkgdir = os.path.dirname(marker(repo, parent, full, s["pkg"])[0].split(":")[0]) if s["pkg"] == "" else s["pkg"]
        mk, in_test = marker(repo, parent, full, s["pkg"])
        mfile = mk.split(":")[0]
        pkgdir = os.path.dirname(mfile)
        if std:
            lic, mod, hz, scope = ("BSD-3-Clause" if licence(repo, parent) == "BSD-3-Clause" else licence(repo, parent)), "std", "std-tests", "std"
        else:
            lic = licence(repo, parent)
            moddir = nearest_mod_git(repo, parent, pkgdir)
            mod = (module_path(repo, parent, moddir) if moddir is not None else "") or s["module"]
            hz, scope = harness(repo, parent, pkgdir), "pkg"
        if std:
            fob = "yes:master" if git(os.path.join(a.cache, "golang__go.branch.git"), "merge-base", "--is-ancestor", full, "refs/gm/master")[0] == 0 else "unknown:std-cache"
        else:
            br = branches.setdefault(repo_url, default_branch(repo_url))
            fob = on_branch(repo, repo_url, full, br, fix_date)
            if fob.startswith("no:") and s.get("release_tag"):
                fob = on_release(repo, repo_url, full, s["release_tag"], fix_date)
        if not mk:
            builds, tc, status, reason = "-", "-", "unresolved", "no .go change in the fix diff"
        elif std:
            builds, tc, status, reason = "std-toolchain", "std-toolchain", "feasible-toolchain", ""
        elif a.no_build:
            builds, tc, status, reason = "-", "-", "unbuilt", ""
        else:
            builds, tc = build(repo, rid, mod, parent, pkgdir, a.scratch)
            status = "feasible" if builds == "ok" else ("feasible-modinit" if builds == "ok-modinit" else "infeasible-build")
            reason = "" if status != "infeasible-build" else builds
        if status.startswith("feasible") and not fob.startswith("yes"):
            status, reason = "excluded", f"fix-unmerged: {fob}"
        if status.startswith("feasible") and lic in ("unknown", "none-file"):
            status, reason = "excluded", f"licence-unknown: {lic}"
        dup = ""
        for k in [full] + ids:
            if k.lower() in known:
                dup = known[k.lower()]; break
            if k.lower() in seen:
                dup = seen[k.lower()]; break
        if dup:
            status, reason = "duplicate", f"duplicate_of {dup}"
        for k in [full] + ids:
            seen.setdefault(k.lower(), rid)
        adv = adv or fix_date
        post = "yes" if adv >= CUTOFF else "no"
        row = dict(id=rid, stratum="concurrency" if s["class_gap"] == "5" else "input", source=s["source"],
                   visibility="undecided", module=mod, repo=repo_url, ref_ids=",".join(ids), fix_commit=full,
                   vulnerable_parent=parent, fix_date=fix_date, advisory_date=adv, post_cutoff_2026_06=post,
                   found_by=s["found_by"], oss_fuzz_project="", reach_marker=mk, marker_in_test=in_test,
                   build_scope=scope, builds=builds, tests_typecheck=tc, fix_on_branch=fob, status=status,
                   reason=reason, split="-")
        row["class"] = CLASS169[s["class_gap"]]
        row["oracle"] = ORACLE169[s["oracle_needed"]]
        row["trigger"] = "schedule" if s["class_gap"] == "5" else "input"
        row["licence"] = lic
        row["harness_at_vuln"] = hz
        rows.append(row)
        extras.append(dict(id=rid, class_gap=s["class_gap"], oracle_needed=s["oracle_needed"],
                           oracle_effort=s["oracle_effort"], duplicate_of=dup.split(" ")[-1] if dup else "",
                           fix_year=fix_date[:4], std_row="yes" if std else "no", note=s["note"]))
        log(f"ACT row {rid} {mod} {full[:10]} {status} {reason}")
    if a.probe:
        return
    for r in rows:
        if r["status"] in ("excluded", "infeasible-build", "duplicate"):
            excluded.append((r["id"], r["ref_ids"], f'{r["status"]}: {r["reason"]}'))
    per = {}
    for r, x in sorted(zip(rows, extras), key=lambda p: p[0]["id"]):   # cap 10 usable rows per class, lowest id first
        if r["status"].startswith("feasible"):
            per[x["class_gap"]] = per.get(x["class_gap"], 0) + 1
            if per[x["class_gap"]] > 10:
                r["status"], r["reason"] = "reserve", "class cap 10 (QUOTAS.md)"
    for name, cols, data in (("gap-candidates.tsv", COLS, rows), ("gap-extra.tsv", EXTRA, extras)):
        with open(os.path.join(HERE, name), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols, delimiter="\t", lineterminator="\n")
            w.writeheader()
            for r in data:
                w.writerow({c: r.get(c, "") for c in cols})
    with open(os.path.join(HERE, "gap-excluded.tsv"), "w") as f:
        f.write("id\tref_ids\treason\n")
        for rid, refs, reason in excluded:
            f.write(f"{rid}\t{refs}\t{reason}\n")
    log(f"wrote {len(rows)} rows, {len(excluded)} listed in gap-excluded.tsv")


if __name__ == "__main__":
    main()
