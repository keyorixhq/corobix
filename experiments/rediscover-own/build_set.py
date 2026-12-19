#!/usr/bin/env python3
"""Assemble the rediscovery benchmark set from OUR OWN fixed first-party defects.

Reads the private fuzz-corpus registry, selects first-party / active records whose
source is fuzz or differential and that have a merged fix PR, resolves each fix PR
to its merge commit and to the PARENT commit (the vulnerable state) in read-only
clones, checks feasibility without running any harness, and writes:

  set.tsv        one row per selected record (status + reason, reach_marker)
  excluded.tsv   every first-party active record that was NOT selected, with the reason
  build.json     cache of `go build ./...` results per vulnerable parent (--build)

Only ids, classes, dates, hashes, PR numbers, file paths and line numbers are written.
No crash bytes, no reproducer contents and no registry prose are copied.

Usage (paths are examples; all clones are read-only):
  python3 build_set.py --registry <fuzz-corpus>/registry/findings \
      --keyorix <keyorix clone> --sdks <keyorix-sdks clone> [--build --pins <dir>]

PR merge commits come from prs.json (written from `kgh pr view`, because gh cannot be
called from inside the sandbox); every hash is re-verified against the local clones.
"""
import argparse, collections, glob, json, os, re, shutil, subprocess, sys, tarfile, io

HERE = os.path.dirname(os.path.abspath(__file__))

# class -> (oracle kind, can a crash/differential/property check see it?)
# Substring keys are matched against the registry `class` value, first match wins.
ORACLES = [
    ("fold-mismatch", "differential: SQLite vs Postgres backend results compared (needs a Postgres at run time)", True),
    ("unordered-pagination", "property/differential: page order must be total and equal across backends (needs Postgres)", True),
    ("differential", "differential: two backends/implementations compared, mismatch fails the test", True),
    ("parser-differential", "differential: two implementations compared, mismatch fails the test", True),
    ("roundtrip", "property: encode/decode round-trip equality inside the fuzz target", True),
    ("crash-consistency", "property: post-crash invariant checked inside the fuzz target (fault hooks)", True),
    ("fault-injection", "property: invariant after injected storage fault inside the fuzz target", True),
    ("atomicity", "property: all-or-nothing state check after injected fault inside the fuzz target", True),
    ("error-swallowed", "property: injected error must surface, checked inside the fuzz target", True),
    ("best-effort-panic", "property: committed state survives a panicking side effect", True),
    ("auth-cache-race", "property: linearizability check under concurrency (race detector helps)", True),
    ("auth-bypass", "property: forged/wrapped input must be rejected, checked inside the fuzz target", True),
    ("jwt-constraint", "property: one violated constraint must reject the token", True),
    ("fail-open", "property: hostile backend answer must be rejected (fail closed)", True),
    ("type-confusion", "property: hostile backend answer must be rejected (fail closed)", True),
    ("unbounded-redirect", "property: hostile backend redirect must not be followed", True),
    ("ssrf-redirect", "property: hostile backend redirect must not be followed", True),
    ("dos-memory", "resource: response size / allocation bound exceeded", True),
    ("unbounded-response", "resource: response size bound exceeded", True),
    ("log-leak", "property: canary string must not appear in log output", True),
    ("terminal-escape", "property: output must not contain control sequences", True),
    ("migration-ordering", "property: concurrent duplicate create must yield exactly one row", True),
    ("authz-error-swallowed", "property: injected error must surface as deny, checked inside the target", True),
    ("credential-disclosure", "differential across SDK runtimes (python/java/node), not Go", False),
    ("information-exposure", "differential across SDK runtimes (python/java/node), not Go", False),
    ("option-injection", "taint check on argv (dashdiag)", False),
    ("durability-no-fsync", "no crash/differential/property oracle (needs power-loss, not observable by a test)", False),
]

FUZZ_RE = re.compile(r"\bFuzz[A-Z]\w*")
TEST_RE = re.compile(r"\bTest[A-Z]\w*")
FILE_RE = re.compile(r"(?:[\w.-]+/)*[\w.-]+_test\.go")
PKG_RE = re.compile(r"\b(?:internal|server|cli)(?:/[A-Za-z0-9_]+)+")


def first_err(text):
    """First stderr line that is not the sandbox's nice(5) wrapper warning."""
    for l in text.strip().splitlines():
        if ".go:" in l and "nice(5)" not in l:
            return l.split("/")[-1] if l.startswith("/") else l
    for l in text.strip().splitlines():
        if "nice(5)" not in l and not l.startswith("go: downloading"):
            return l
    return ""


def sh(*cmd, cwd=None, check=False, timeout=None):
    env = dict(os.environ)
    if cwd and os.path.basename(cwd.rstrip("/")) == "cli":
        env["GOWORK"] = "off"  # old commits carry a go.work that omits the separate cli module
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stderr.strip()[:200]}")
    return r


class Repo:
    def __init__(self, path):
        self.path = path
        self._ls = {}

    def git(self, *a):
        return sh("git", "-C", self.path, *a).stdout.strip()

    def exists(self, rev):
        return sh("git", "-C", self.path, "cat-file", "-e", rev + "^{commit}").returncode == 0

    def parents(self, rev):
        return self.git("rev-list", "--parents", "-n1", rev).split()[1:]

    def files(self, rev):
        if rev not in self._ls:
            self._ls[rev] = set(self.git("ls-tree", "-r", "--name-only", rev).splitlines())
        return self._ls[rev]

    def has_func(self, rev, name):
        out = self.git("grep", "-l", "-E", rf"^func {re.escape(name)}\(", rev, "--", "*_test.go")
        return [l.split(":", 1)[1] for l in out.splitlines()]

    def diff_files(self, a, b):
        return self.git("diff", "--name-only", a, b).splitlines()

    def show(self, rev, path):
        return sh("git", "-C", self.path, "show", f"{rev}:{path}").stdout


def load_registry(d):
    recs = []
    for f in sorted(glob.glob(os.path.join(d, "KFZ-*.json"))):
        recs.append(json.load(open(f)))
    return recs


def idents(r):
    """Identifiers only (func names, test files, package dirs) from registry fields."""
    txt = " ".join(str(r.get("repro", {}).get(k, "")) for k in ("regression_test", "private_path")) + " " + r.get("notes", "")
    fz = sorted(set(FUZZ_RE.findall(txt)))
    ts = sorted(set(TEST_RE.findall(txt)))
    fl = sorted(set(FILE_RE.findall(txt)))
    pk = sorted(set(PKG_RE.findall(txt)))
    return fz, ts, fl, pk


def oracle_for(cls):
    for key, desc, ok in ORACLES:
        if key in cls:
            return desc, ok
    return "unknown class: no oracle assigned", False


def first_marker(repo, parent, merge, files, pkg_hint):
    """First hunk the fix changes in a non-test .go file at the vulnerable parent.
    Returns (file:line, n_candidate_files) or (None, reason)."""
    cands = [f for f in files if f.endswith(".go") and not f.endswith("_test.go") and "/testdata/" not in f]
    if not cands:
        return None, "fix diff changes no non-test .go file"
    pref = [f for f in cands if any(f.startswith(p + "/") or os.path.dirname(f) == p for p in pkg_hint)]
    order = sorted(pref) + sorted(f for f in cands if f not in pref)
    for f in order:
        if f not in repo.files(parent):
            continue  # file is new in the fix: nothing to reach at the parent
        old = repo.show(parent, f).splitlines()
        imp = (0, -1)
        for i, l in enumerate(old):
            if l.startswith("import ("):
                for j in range(i, len(old)):
                    if old[j].startswith(")"):
                        imp = (i + 1, j + 1)
                        break
                break
        d = repo.git("diff", "-U0", parent, merge, "--", f)
        for m in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@.*\n((?:[+-].*\n?)*)", d + "\n", re.M):
            a = int(m.group(1)); b = int(m.group(2)) if m.group(2) is not None else 1
            body = [l[1:].strip() for l in m.group(3).splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]
            line = a if b > 0 else a + 1
            if imp[0] <= line <= imp[1]:
                continue
            if all((not x) or x.startswith("//") or x.startswith('"') or x.startswith("import") for x in body):
                continue
            return f"{f}:{line}", len(cands)
    return None, "every changed hunk is imports/comments or in files new in the fix"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", required=True)
    ap.add_argument("--keyorix", required=True)
    ap.add_argument("--sdks", required=True)
    ap.add_argument("--prs", default=os.path.join(HERE, "prs.json"))
    ap.add_argument("--out", default=HERE)
    ap.add_argument("--build", action="store_true", help="run `go build ./...` per vulnerable parent (compile only)")
    ap.add_argument("--pins", default=None, help="export dir for --build (one subdir per parent short hash)")
    a = ap.parse_args()

    repos = {"keyorixhq/keyorix": Repo(a.keyorix), "keyorixhq/keyorix-sdks": Repo(a.sdks)}
    prs = json.load(open(a.prs))
    build_path = os.path.join(a.out, "build.json")
    builds = json.load(open(build_path)) if os.path.exists(build_path) else {}

    recs = load_registry(a.registry)
    fp_active = [r for r in recs if r.get("scope") == "first-party" and r.get("disposition") == "active"]
    sys.stderr.write(f"registry: {len(recs)} records, first-party active: {len(fp_active)}, "
                     f"by source: {dict(collections.Counter(r.get('source') or '(empty)' for r in fp_active))}, "
                     f"with fix_prs: {sum(1 for r in fp_active if r.get('fix_prs'))}, "
                     f"dates.fixed: {sum(1 for r in fp_active if r.get('dates', {}).get('fixed'))}, "
                     f"crashers: {sum(1 for r in fp_active if r.get('crashers'))}, "
                     f"repro: {sum(1 for r in fp_active if r.get('repro'))}\n")

    excluded, selected = [], []
    for r in sorted(fp_active, key=lambda x: x["id"]):
        src = r.get("source") or "(empty)"
        merged = [p for p in r.get("fix_prs", []) if p.get("state") == "MERGED"]
        if src not in ("fuzz", "differential"):
            excluded.append((r["id"], src, "source is not fuzz/differential"))
        elif not merged:
            excluded.append((r["id"], src, "no merged fix PR in the record"))
        else:
            selected.append((r, merged))

    # PR -> selected ids (to flag a fix PR that carries several defects)
    pr_users = collections.defaultdict(set)
    for r, merged in selected:
        for p in merged:
            pr_users[(p["repo"], str(p["number"]))].add(r["id"])

    rows = []
    for r, merged in selected:
        row = collections.OrderedDict()
        row["id"] = r["id"]
        row["class"] = r["class"]
        row["severity"] = r["severity"]
        row["security"] = str(bool(r.get("security"))).lower()
        row["found"] = r["dates"].get("found") or ""
        row["fixed"] = r["dates"].get("fixed") or ""
        row["module"] = r["module"]
        resolved = []
        for p in merged:
            repo_name, num = p["repo"], str(p["number"])
            info = prs.get(repo_name, {}).get(num)
            repo = repos.get(repo_name)
            if not info or not repo or not repo.exists(info["merge"]):
                resolved.append((repo_name, num, None, None, info and info["merged_at"]))
                continue
            par = repo.parents(info["merge"])
            resolved.append((repo_name, num, info["merge"], par[0] if par else None, info["merged_at"]))
        row["fix_prs"] = ";".join(f"{x[0]}#{x[1]}" for x in resolved)
        row["merge_commits"] = ";".join((x[2] or "UNRESOLVED") for x in resolved)
        ok = [x for x in resolved if x[2] and x[3]]
        first = min(ok, key=lambda x: x[4]) if ok else None  # earliest fix = last state with the defect
        row["vulnerable_parent"] = first[3] if first else "UNRESOLVED"
        row["parent_of_pr"] = f"{first[0]}#{first[1]}" if first else ""
        fz, ts, fl, pk = idents(r)
        row["fuzz_target"] = ",".join(fz) or "none-named"
        harness_bits = []
        at_vuln, kind, changed, hint = "unknown", "unknown", "", ""
        repo = repos.get(first[0]) if first else None
        if first and repo and first[0] == "keyorixhq/keyorix":
            parent = first[3]
            merges = [x[2] for x in sorted(ok, key=lambda x: x[4])]
            fixdiff = repo.diff_files(parent, first[2])
            found_p = found_m = False
            names = []
            for n in fz + ts:
                hp = repo.has_func(parent, n)
                hm = [h for m in merges for h in repo.has_func(m, n)]
                if hp or hm:
                    harness_bits.append(f"{n}@{(hp or hm)[0]}")
                    names.append(n)
                    if (hp or hm)[0] in fixdiff and hp:
                        changed = "yes"
                found_p |= bool(hp); found_m |= bool(hm)
            for f in fl:
                inp = [x for x in repo.files(parent) if x == f or x.endswith("/" + f)]
                full = [x for m in merges for x in repo.files(m) if x == f or x.endswith("/" + f)]
                if inp or full:
                    harness_bits.append((inp or full)[0])
                    if inp and inp[0] in fixdiff:
                        changed = "yes"
                found_p |= bool(inp); found_m |= bool(full)
            if found_p:
                at_vuln = "at-vulnerable-commit"
            elif found_m:
                at_vuln = "copy-from-fix-commit"
            elif harness_bits or fz or ts or fl:
                at_vuln = "named-but-not-in-repo"
            else:
                at_vuln = "not-stated"
            if any(n.startswith("Fuzz") for n in names):
                kind = "fuzz-target"
            elif any("Differential" in n for n in names):
                kind = "differential-test"
            elif harness_bits:
                kind = "fixed-test"
            added = repo.git("diff", "-U0", parent, first[2], "--", "*_test.go")
            hint = ",".join(sorted(set(re.findall(r"^\+func ((?:Fuzz|Test)\w+)\(", added, re.M)))[:8])[:240]
            hdirs = {os.path.dirname(h.split("@")[-1]) for h in harness_bits if "/" in h.split("@")[-1]}
            pk = sorted(set(pk) | hdirs)
        row["harness"] = ";".join(harness_bits) if harness_bits else "unknown"
        row["harness_kind"] = kind
        row["harness_at_vuln"] = at_vuln
        row["harness_changed_by_fix"] = changed or "no"
        row["fix_added_test_funcs"] = hint or "-"
        orc, orc_ok = oracle_for(r["class"])
        row["oracle"] = orc

        # reach marker
        marker, mconf, mreason = "", "none", ""
        if first and first[0] == "keyorixhq/keyorix":
            for x in sorted(ok, key=lambda x: x[4]):
                files = repos[x[0]].diff_files(x[3], x[2])
                m, extra = first_marker(repos[x[0]], x[3], x[2], files, pk)
                if m:
                    marker = m
                    shared = len(pr_users[(x[0], x[1])]) > 1
                    mconf = "shared-pr" if shared else "single-pr"
                    mreason = f"PR {x[1]}; {extra} candidate files" + ("; PR also fixes " + ",".join(sorted(pr_users[(x[0], x[1])] - {r['id']})) if shared else "")
                    break
                mreason = extra
        elif first:
            mreason = "non-Go SDK repo: no Go line-hit instrumentation"
        else:
            mreason = "fix PR not resolved"
        row["reach_marker"] = marker or "undetermined"
        row["marker_conf"] = mconf
        row["marker_note"] = mreason

        # builds
        bkey = row["vulnerable_parent"]
        b = builds.get(bkey, {})
        row["builds"] = b.get("result", "unchecked")
        row["harness_compiles"] = builds.get("compile:" + row["id"], {}).get("result", "unchecked")
        row["engine_comparable"] = "yes" if row["harness_kind"] in ("fuzz-target", "differential-test") else "no"
        row["_orc_ok"] = orc_ok
        row["_module_go"] = first is not None and first[0] == "keyorixhq/keyorix"
        row["_fix_has_cli"] = any(f.startswith("cli/") for f in (repo.diff_files(first[3], first[2]) if first and first[0] == "keyorixhq/keyorix" else []))
        rows.append(row)

    # status
    for row in rows:
        reasons = []
        if not row["_module_go"]:
            st = "infeasible"; reasons.append("not a Go module under keyorix (SDK differential across runtimes)" if row["vulnerable_parent"] != "UNRESOLVED" else "fix PR unresolved")
        elif not row["_orc_ok"]:
            st = "infeasible"; reasons.append("no crash/differential/property oracle for this class")
        elif row["builds"] == "fail":
            st = "infeasible"; reasons.append("vulnerable parent does not build: " + builds.get(row["vulnerable_parent"], {}).get("error", ""))
        elif row["harness_at_vuln"] in ("at-vulnerable-commit", "copy-from-fix-commit"):
            st = "feasible"
            if row["harness_at_vuln"] == "copy-from-fix-commit":
                reasons.append("harness is test-only code added by the fix: copy unchanged from the merge commit")
            if row["harness_changed_by_fix"] == "yes":
                reasons.append("harness file is modified by the fix: use the fix-commit version")
            if row["harness_compiles"] == "fail":
                st = "needs-harness-rebuild"
                reasons.append("harness does not compile at the vulnerable commit even after copy-in: " + builds.get("compile:" + row["id"], {}).get("error", ""))
            elif row["builds"] == "unchecked" or row["harness_compiles"] == "unchecked":
                st = "unchecked"; reasons.append("build/compile not yet checked (run with --build)")
            if st == "feasible" and row["engine_comparable"] == "no":
                reasons.append("oracle is a fixed test (no input search): cannot separate fuzz engines, only harness variants")
        else:
            st = "needs-harness-rebuild"
            reasons.append("harness not in the repo at either commit (" + row["harness_at_vuln"] + "); original lives only in the private corpus or is not stated")
        row["status"] = st
        row["reason"] = "; ".join(reasons) or "harness at vulnerable commit, parent builds, oracle observable"
        for k in [k for k in row if k.startswith("_")]:
            del row[k]

    cols = list(rows[0].keys())
    with open(os.path.join(a.out, "set.tsv"), "w") as f:
        f.write("\t".join(cols) + "\n")
        for row in rows:
            f.write("\t".join(str(row[c]).replace("\t", " ") for c in cols) + "\n")
    with open(os.path.join(a.out, "excluded.tsv"), "w") as f:
        f.write("id\tsource\treason\n")
        for e in excluded:
            f.write("\t".join(e) + "\n")
    cnt = collections.Counter(r["status"] for r in rows)
    sys.stderr.write(f"selected {len(rows)}, excluded {len(excluded)}, status {dict(cnt)}\n")

    if a.build:
        if not a.pins:
            sys.exit("--build needs --pins <dir>")
        os.makedirs(a.pins, exist_ok=True)
        # sumdb verification stays ON. Where the default GOPATH is read-only (sandbox) its sumdb cache cannot be
        # written, so point GOPATH at a scratch dir and keep the existing module cache via GOMODCACHE.
        gp = os.path.join(os.path.dirname(os.path.abspath(a.pins)), "gopath")
        os.makedirs(gp, exist_ok=True)
        os.environ.setdefault("GOMODCACHE", sh("go", "env", "GOMODCACHE").stdout.strip())
        os.environ["GOPATH"] = gp
        parents = sorted({(r["vulnerable_parent"], r["parent_of_pr"]) for r in rows if r["vulnerable_parent"] != "UNRESOLVED" and r["parent_of_pr"].startswith("keyorixhq/keyorix#")})
        for h, _ in parents:
            if h in builds:
                continue
            d = os.path.join(a.pins, h[:12])
            if not os.path.exists(os.path.join(d, ".pinned")):
                os.makedirs(d, exist_ok=True)
                # .claude/ is excluded: the tooling sandbox refuses writes there and a build does not need it
                p = subprocess.run(["git", "-C", a.keyorix, "archive", h, "--", ".", ":(exclude).claude"], capture_output=True)
                tarfile.open(fileobj=io.BytesIO(p.stdout)).extractall(d, filter="data")
                open(os.path.join(d, ".pinned"), "w").write(h + "\n")
            res, err = "ok", ""
            for sub in (".", "cli"):
                if sub == "cli" and not os.path.exists(os.path.join(d, "cli", "go.mod")):
                    continue
                if sub == "cli" and not any(r["vulnerable_parent"] == h and ("cli/" in r["harness"] or r["reach_marker"].startswith("cli/")) for r in rows):
                    continue
                t = sh("go", "build", "./...", cwd=os.path.join(d, sub), timeout=1500)
                if t.returncode:
                    res = "fail"
                    err = (sub + ": " + first_err(t.stderr))[:160]
                    break
            builds[h] = {"result": res, "error": err}
            json.dump(builds, open(build_path, "w"), indent=1, sort_keys=True)
            sys.stderr.write(f"build {h[:12]}: {res} {err}\n")
        # harness compile check: copy the harness files the row needs from the fix commit into the
        # exported vulnerable tree, `go test -c` (compile + link, runs nothing), then restore.
        for row in rows:
            key = "compile:" + row["id"]
            if key in builds or row["vulnerable_parent"] == "UNRESOLVED" or not row["parent_of_pr"].startswith("keyorixhq/keyorix#"):
                continue
            if builds.get(row["vulnerable_parent"], {}).get("result") != "ok" or row["harness"] == "unknown":
                continue
            d = os.path.join(a.pins, row["vulnerable_parent"][:12])
            hfiles = sorted({h.split("@")[-1] for h in row["harness"].split(";")})
            merges = row["merge_commits"].split(";")
            touched, res, err = [], "ok", ""
            for f in hfiles:
                src = next((sh("git", "-C", a.keyorix, "show", f"{m}:{f}").stdout for m in merges if sh("git", "-C", a.keyorix, "cat-file", "-e", f"{m}:{f}").returncode == 0), None)
                if src is None:
                    continue
                dst = os.path.join(d, f)
                orig = open(dst).read() if os.path.exists(dst) else None
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                open(dst, "w").write(src)
                touched.append((dst, orig))
            outbin = os.path.join(os.environ.get("TMPDIR", "/tmp"), "rediscover-compile.test")
            for pkgdir in sorted({os.path.dirname(f) for f in hfiles}):
                mod, rel = (os.path.join(d, "cli"), os.path.relpath(pkgdir, "cli")) if pkgdir.startswith("cli/") else (d, pkgdir)
                t = sh("go", "test", "-c", "-o", outbin, "./" + rel, cwd=mod, timeout=1500)
                if t.returncode:
                    res = "fail"; err = (pkgdir + ": " + first_err(t.stderr))[:160]
                    break
            for dst, orig in touched:
                if orig is None:
                    os.remove(dst)
                else:
                    open(dst, "w").write(orig)
            builds[key] = {"result": res, "error": err}
            json.dump(builds, open(build_path, "w"), indent=1, sort_keys=True)
            sys.stderr.write(f"compile {row['id']}: {res} {err}\n")
        sys.stderr.write("re-run without --build to refresh set.tsv from build.json\n")


if __name__ == "__main__":
    main()
