#!/usr/bin/env python3
"""Build candidates.tsv for the Go Magma manifest from seeds.tsv.

seeds.tsv holds only identifiers and our own labels (repo, fix commit, advisory/issue ids, class, oracle).
Everything else is resolved here with git and the Go toolchain:

  vulnerable_parent   git rev-parse <fix>^1 (first parent for a merge commit)
  reach_marker        first changed line of the fix diff, in vulnerable-parent coordinates (non-test .go first)
  licence             SPDX id guessed from the LICENSE/COPYING file at the vulnerable parent (text is read, never stored)
  harness_at_vuln     native fuzz functions in the marker's package, or a go-fuzz style Fuzz(data []byte) int
  fix_on_branch       the fix commit is an ancestor of the default branch (or the branch named in seeds.tsv)
  builds              compile-only `go build` at the vulnerable parent (CGO_ENABLED=0, GOTOOLCHAIN=local)
  tests_typecheck     compile-only `go vet` of the marker's package (type-checks its tests, runs nothing)

Third-party trees are untrusted data: nothing from them is executed. Only git, `go mod init/tidy`,
`go build` and `go vet` run on them, never `go generate`, scripts or Makefiles.

Usage:
  build_candidates.py [--cache DIR] [--scratch DIR] [--ossfuzz-repos FILE] [--only ID,ID] [--no-build] [--probe]
Defaults: cache = $GOMAGMA_CACHE or ./tmp/gomagma-cache, scratch = $GOMAGMA_SCRATCH or ./tmp/gomagma-build.
--probe prints fix subject and changed files per row (to label class/oracle in seeds.tsv) and writes nothing.
"""
import argparse, csv, datetime, hashlib, math, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
SPLIT_SEED = "go-magma-1/split/v1"   # PROTOCOL.md section 2; changing it is a protocol amendment
DEV_SHARE = 0.4
CLASS_CAP = 0.4
CUTOFF = "2026-07-01"                 # post_cutoff_2026_06: advisory date after June 2026
COLS = ["id", "stratum", "source", "visibility", "module", "repo", "ref_ids", "fix_commit", "vulnerable_parent",
        "fix_date", "advisory_date", "post_cutoff_2026_06", "found_by", "class", "oracle", "trigger", "licence",
        "harness_at_vuln", "oss_fuzz_project", "reach_marker", "marker_in_test", "build_scope", "builds",
        "tests_typecheck", "fix_on_branch", "status", "reason", "split"]
LOG = None


def log(msg):
    line = f"{datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ} build_candidates: {msg}"
    print(line, file=sys.stderr, flush=True)
    if LOG:
        LOG.write(line + "\n"); LOG.flush()


def run(cmd, cwd=None, env=None, timeout=900, check=False):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout,
                           errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip()[:300]}")
    return p.returncode, p.stdout, p.stderr


def git(repo, *args, **kw):
    return run(["git", "--git-dir", repo, *args], **kw)


def cache_repo(cache, url):
    m = re.match(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?$", url)
    name = f"{m.group(1)}__{m.group(2)}.git" if m else re.sub(r"\W+", "_", url) + ".git"
    path = os.path.join(cache, name)
    if not os.path.isdir(path):
        run(["git", "init", "-q", "--bare", "--template=", path], check=True)
        log(f"ACT init cache {path}")
    return path


def complete(repo, sha):
    """True when the fix and its first parent are present with all trees and blobs. A commit can be
    present without its trees after a tree:0 branch fetch (on_branch); reading it would then fetch
    objects one by one, so this check never triggers a lazy fetch."""
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1")
    rc, out, _ = git(repo, "rev-list", "--objects", "--missing=print", "--no-walk", sha, f"{sha}^1", env=env)
    return rc == 0 and not any(l.startswith("?") for l in out.splitlines())


def fetch(repo, url, sha, blobless):
    if complete(repo, sha):
        return True
    present = git(repo, "cat-file", "-e", f"{sha}^{{commit}}", env=dict(os.environ, GIT_NO_LAZY_FETCH="1"))[0] == 0
    args = ["fetch", "-q", "--depth", "2"] + (["--refetch"] if present else []) + \
        (["--filter=blob:none"] if blobless else []) + [url, sha]
    for _ in range(3):  # "shallow file has changed" is transient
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
    if not found:
        return "none-file"
    return "+".join(sorted(set(found)))


def marker(repo, parent, fix, pkg=""):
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
    if pkg:  # seeds.tsv names the package when the fix also touches other packages
        prod = [h for h in prod if os.path.dirname(h[0]) == pkg] or prod
    f, ln = (prod or hunks)[0]
    return f"{f}:{ln}", ("no" if prod else "yes")


def harness(repo, rev, pkgdir):
    spec = f"{pkgdir}/*_test.go" if pkgdir not in ("", ".") else "*_test.go"
    _, out, _ = git(repo, "grep", "-c", "-E", r"^func Fuzz[A-Za-z0-9_]*\(", rev, "--", spec)
    n = sum(int(l.rsplit(":", 1)[1]) for l in out.splitlines() if ":" in l and pkgdir in l)
    if n:
        return f"native:{n}"
    _, out, _ = git(repo, "grep", "-l", "-E", r"^func Fuzz\(data \[\]byte\) int", rev, "--", "*.go")
    if out.strip():
        return "gofuzz"
    return "none"


def default_branch(url):
    rc, out, _ = run(["git", "ls-remote", "--symref", url, "HEAD"], timeout=120)
    m = re.search(r"ref: refs/heads/(\S+)\s+HEAD", out)
    return m.group(1) if m else ""


def on_branch(repo, url, fix, branch, fix_date):
    if not branch:
        return "unknown:no-default-branch"
    # commit history only (tree:0). A shallow cut can hide the path to the fix, so a "no" from the
    # shallow fetch is re-checked once on the full commit history before it counts.
    since = (datetime.date.fromisoformat(fix_date) - datetime.timedelta(days=60)).isoformat()
    ref = f"refs/gm/branch/{branch}"
    # commit-only history goes to a separate bare repo: a tree:0 fetch into the object cache would leave
    # commits there without trees, and reading them later would fetch objects one by one
    repo = repo[:-4] + ".branch.git"
    if not os.path.isdir(repo):
        run(["git", "init", "-q", "--bare", "--template=", repo], check=True)
    for deep in ([f"--shallow-since={since}"], ["--unshallow"]):
        if deep == ["--unshallow"] and not os.path.exists(os.path.join(repo, "shallow")):
            break
        rc, _, err = git(repo, "fetch", "-q", "--filter=tree:0", *deep, url,
                         f"+refs/heads/{branch}:{ref}", timeout=3600)
        if rc:
            return f"unknown:fetch-{branch}"
        if git(repo, "merge-base", "--is-ancestor", fix, ref)[0] == 0:
            return f"yes:{branch}"
    return f"no:{branch}"


def go_env(vendor):
    env = dict(os.environ, CGO_ENABLED="0", GOTOOLCHAIN="local", GOWORK="off", GOFLAGS=f"-trimpath -mod={'vendor' if vendor else 'mod'}")
    env.pop("GOROOT", None)
    # keep the shared module cache but give the checksum-database cache a writable GOPATH (the sandbox
    # cannot write ~/go/pkg/sumdb); module checksums are still verified against sum.golang.org
    env.setdefault("GOMODCACHE", os.path.expanduser("~/go/pkg/mod"))
    env["GOPATH"] = os.environ.get("GOMAGMA_GOPATH", os.path.abspath("tmp/gomagma-gopath"))
    return env


def nearest_mod(root, pkgdir):
    d = pkgdir
    while True:
        if os.path.isfile(os.path.join(root, d, "go.mod")):
            return d
        if d in ("", "."):
            return None
        d = os.path.dirname(d)


def nearest_mod_git(repo, rev, pkgdir):
    d = pkgdir if pkgdir not in ("", ".") else ""
    while True:
        if git(repo, "cat-file", "-e", f"{rev}:{d + '/' if d else ''}go.mod")[0] == 0:
            return d
        if not d:
            return None
        d = os.path.dirname(d)


def build(repo, row, parent, pkgdir, scratch):
    if row["module"] == "std":
        return "std-toolchain", "std-toolchain", "std"
    dest = os.path.join(scratch, f"{row['id']}-{parent[:12]}")
    if not os.path.isdir(dest):
        part = dest + ".part"  # renamed only after a complete export, so a rerun never reuses a partial tree
        os.makedirs(part, exist_ok=True)
        p1 = subprocess.Popen(["git", "--git-dir", repo, "archive", parent], stdout=subprocess.PIPE)
        # the sandbox refuses to write .gitmodules; it is not needed to compile
        subprocess.run(["tar", "-x", "--exclude", ".gitmodules", "-C", part], stdin=p1.stdout, check=True); p1.wait()
        os.rename(part, dest)
        log(f"ACT exported {parent[:12]} -> {dest}")
    # decide from the commit, not the export: a reused export already has the go.mod this script made
    moddir = nearest_mod_git(repo, parent, pkgdir)
    modinit = moddir is None
    if modinit:
        moddir = ""
        if not os.path.isfile(os.path.join(dest, "go.mod")):
            rc, _, err = run(["go", "mod", "init", row["module"]], cwd=dest, env=go_env(False))
            if rc:
                return f"fail-modinit:{err.strip().splitlines()[-1][:80] if err.strip() else rc}", "-", "module"
            rc, _, err = run(["go", "mod", "tidy", "-e"], cwd=dest, env=go_env(False), timeout=1200)
            log(f"ACT go mod init+tidy {row['id']} rc={rc}")
    mroot = os.path.join(dest, moddir)
    rel = os.path.relpath(os.path.join(dest, pkgdir), mroot)
    vendor = os.path.isfile(os.path.join(mroot, "vendor", "modules.txt"))
    # SELECTION.md: compile the package that holds the reach marker; "module" builds ./... instead
    scope = row.get("build_scope") or "pkg"
    target = "./..." if scope == "module" else ("./" + rel if rel != "." else ".")
    pkg = "./" + rel if rel != "." else "."
    rc, _, err = run(["go", "build", target], cwd=mroot, env=go_env(vendor), timeout=1800)
    if rc and not vendor and "missing go.sum entry" in err:
        run(["go", "mod", "download"], cwd=mroot, env=go_env(False), timeout=1200)
        rc, _, err = run(["go", "build", target], cwd=mroot, env=go_env(vendor), timeout=1800)
    first = next((l for l in err.splitlines() if l.strip() and "nice(5)" not in l and not l.startswith(("go: downloading", "go: finding"))), str(rc))
    b = ("ok" if rc == 0 else "fail:" + first.strip()[:90]) + ("-modinit" if modinit and rc == 0 else "")
    if modinit and rc:
        b = "fail-modinit:" + first.strip()[:80]
    rc2, _, err2 = run(["go", "vet", pkg], cwd=mroot, env=go_env(vendor), timeout=1800)
    t = "ok" if rc2 == 0 else ("typeerr" if re.search(r"(undefined|cannot use|not enough arguments|too many|syntax error|could not import|no required module|missing go.sum)", err2) else "vet-findings")
    log(f"ACT build {row['id']} {target} -> {b}; vet -> {t}")
    return b, t, scope


def split_key(rid):
    return hashlib.sha256(f"{SPLIT_SEED}:{rid}".encode()).hexdigest()


def assign(rows):
    feas = [r for r in rows if r["status"].startswith("feasible")]
    # class cap within the input stratum (SELECTION.md): drop highest split hash first
    inp = [r for r in feas if r["stratum"] == "input"]
    while inp:
        counts = {}
        for r in inp:
            counts[r["class"]] = counts.get(r["class"], 0) + 1
        cls, n = max(counts.items(), key=lambda kv: kv[1])
        if n <= CLASS_CAP * len(inp):
            break
        victim = max((r for r in inp if r["class"] == cls), key=lambda r: split_key(r["id"]))
        victim["status"], victim["reason"] = "reserve", \
            f"class-cap: {cls} above {CLASS_CAP:.0%}; passes every other rule, re-enters when rows of other classes are added"
        inp.remove(victim)
    groups = {}
    for r in rows:
        r["split"] = "-"
        if r["status"].startswith("feasible"):
            groups.setdefault((r["stratum"], r["class"]), []).append(r)
    for g in groups.values():
        g.sort(key=lambda r: split_key(r["id"]))
        ndev = math.floor(DEV_SHARE * len(g) + 0.5)
        for i, r in enumerate(g):
            r["split"] = "dev" if i < ndev else "held-out"


def main():
    global LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default=os.path.join(HERE, "seeds.tsv"))
    ap.add_argument("--out", default=os.path.join(HERE, "candidates.tsv"))
    ap.add_argument("--excluded", default=os.path.join(HERE, "excluded.tsv"))
    ap.add_argument("--cache", default=os.environ.get("GOMAGMA_CACHE", os.path.abspath("tmp/gomagma-cache")))
    ap.add_argument("--scratch", default=os.environ.get("GOMAGMA_SCRATCH", os.path.abspath("tmp/gomagma-build")))
    ap.add_argument("--ossfuzz-repos", help="file with github.com/<owner>/<repo> lines of Go projects in OSS-Fuzz")
    ap.add_argument("--only")
    ap.add_argument("--no-build", action="store_true")
    ap.add_argument("--probe", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True); os.makedirs(a.scratch, exist_ok=True)
    LOG = open(os.path.join(a.scratch, "build_candidates.log"), "a")
    ossf = set()
    if a.ossfuzz_repos:
        ossf = {l.strip().lower() for l in open(a.ossfuzz_repos) if l.strip()}
    seeds = list(csv.DictReader(open(a.seeds), delimiter="\t"))
    only = set(a.only.split(",")) if a.only else None
    prev = {}
    if os.path.exists(a.out):
        prev = {r["id"]: r for r in csv.DictReader(open(a.out), delimiter="\t")}
    rows, branches = [], {}
    log(f"start: {len(seeds)} seeds, cache={a.cache}, scratch={a.scratch}, build={'no' if a.no_build else 'yes'}")
    for i, s in enumerate(seeds, 1):
        if only and s["id"] not in only:
            if s["id"] in prev:
                p = prev[s["id"]]
                if p["reason"].startswith("class-cap"):  # the class cap is recomputed over the whole set every run
                    p["status"] = {"std-toolchain": "feasible-toolchain", "ok-modinit": "feasible-modinit"}.get(p["builds"], "feasible")
                    p["reason"] = "pre-module code: dependency versions are today's" if p["status"] == "feasible-modinit" else \
                        ("std: build the toolchain at the parent on the server" if p["status"] == "feasible-toolchain" else "")
                rows.append(p)
            continue
        t0 = time.time()
        r = {c: s.get(c, "") for c in COLS}
        r["visibility"] = "public"
        r["trigger"] = "schedule" if s["stratum"] == "concurrency" else "input"
        r["oss_fuzz_project"] = "yes" if re.sub(r"^https://", "", s["repo"]).lower() in ossf else "no"
        if s.get("exclude"):
            r.update(status="excluded", reason=s["exclude"])
            rows.append(r); log(f"skip {s['id']}: seed exclusion {s['exclude']}"); continue
        repo = cache_repo(a.cache, s["repo"])
        if not fetch(repo, s["repo"], s["fix_commit"], blobless=False):
            r.update(status="excluded", reason="no-fix-commit:fetch-failed"); rows.append(r); continue
        _, par, _ = git(repo, "rev-list", "--parents", "-n1", s["fix_commit"])
        ps = par.split()[1:]
        if not ps:
            r.update(status="excluded", reason="not-pinnable:no-parent"); rows.append(r); continue
        parent = ps[0]
        r["vulnerable_parent"] = parent
        r["fix_date"] = git(repo, "show", "-s", "--format=%cs", s["fix_commit"])[1].strip()
        r["advisory_date"] = s.get("advisory_date") or r["fix_date"]
        r["post_cutoff_2026_06"] = "yes" if r["advisory_date"] >= CUTOFF else "no"
        mk, in_test = marker(repo, parent, s["fix_commit"], s.get("pkg", ""))
        r["reach_marker"], r["marker_in_test"] = mk, in_test
        pkgdir = s.get("pkg") or (os.path.dirname(mk.split(":")[0]) if mk else "")
        if a.probe:
            subj = git(repo, "show", "-s", "--format=%s", s["fix_commit"])[1].strip()
            files = git(repo, "diff", "--stat=100", parent, s["fix_commit"])[1].strip().splitlines()[-1:]
            print(f"{s['id']}\t{s['repo'].split('/',3)[-1]}\t{subj[:80]}\t{mk}\t{files}", flush=True)
            continue
        r["licence"] = "BSD-3-Clause" if s["module"] == "std" else licence(repo, parent)
        r["harness_at_vuln"] = harness(repo, parent, pkgdir)
        br = s.get("branch") or branches.get(s["repo"]) or default_branch(s["repo"])
        branches.setdefault(s["repo"], br) if not s.get("branch") else None
        r["fix_on_branch"] = on_branch(repo, s["repo"], s["fix_commit"], br, r["fix_date"])
        if a.no_build:
            r["builds"], r["tests_typecheck"], r["build_scope"] = "not-run", "not-run", s.get("build_scope") or "module"
        else:
            r["builds"], r["tests_typecheck"], r["build_scope"] = build(repo, r, parent, pkgdir, a.scratch)
        b = r["builds"]
        if r["fix_on_branch"].startswith("no:"):
            r.update(status="excluded", reason="fix-unmerged: fix commit is not on the branch")
        elif in_test == "yes":
            r.update(status="excluded", reason="internal-entry-only: the fix changes only test code")
        elif b == "std-toolchain":
            r.update(status="feasible-toolchain", reason="std: build the toolchain at the parent on the server")
        elif b == "ok":
            r.update(status="feasible", reason="")
        elif b == "ok-modinit":
            r.update(status="feasible-modinit", reason="pre-module code: dependency versions are today's")
        elif b == "not-run":
            r.update(status="pending-build", reason="")
        else:
            r.update(status="infeasible-build", reason="vulnerable parent does not compile with the current toolchain: " + b)
        if s.get("reason_note"):
            r["reason"] = (r["reason"] + "; " if r["reason"] else "") + s["reason_note"]
        rows.append(r)
        log(f"row {i}/{len(seeds)} {s['id']} {r['status']} ({time.time()-t0:.0f}s)")
    if a.probe:
        return
    assign(rows)
    order = {s["id"]: k for k, s in enumerate(seeds)}
    rows.sort(key=lambda r: order.get(r["id"], 1e9))
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, COLS, delimiter="\t", lineterminator="\n", extrasaction="ignore")
        w.writeheader(); w.writerows(rows)
    with open(a.excluded, "w", newline="") as f:
        f.write("id\tsource\tref_ids\treason\n")
        for r in rows:
            if not r["status"].startswith("feasible") and r["status"] != "reserve":
                f.write(f"{r['id']}\t{r['source']}\t{r['ref_ids']}\t{r['status']}: {r['reason']}\n")
    log(f"done: {len(rows)} rows -> {a.out}")


if __name__ == "__main__":
    main()
