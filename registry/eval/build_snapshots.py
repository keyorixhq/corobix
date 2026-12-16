"""Build the "snapshot as of creation" for the triage ground-truth set (triage-gt/1) and assemble the case file.

Standard library plus fz_scrub (registry/). Subcommands:
  plan      per record: function, stored-input path, how the commit is chosen (exact from the intake issue, or approx)
  replay    one record at a time, in a throwaway `git worktree` at the chosen commit: run the stored input once,
            keep a scrubbed failure tail and the input's sha256 (never its bytes) in the side file
  assemble  side file + labels -> triage-gt-v1.jsonl, validated by triage_gt (leak scan included)
  selftest  run registry/tests/test_build_snapshots.py

Never prints or stores input bytes. commit_basis (exact|approx) and status live ONLY in the side file
(snapshots-meta.jsonl), never inside a case. See BUILD-SNAPSHOTS.md.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import fz_scrub  # noqa: E402
import triage_gt  # noqa: E402

PLACEHOLDER = "(no failure output could be reproduced at the creation commit)"
STATUSES = ("ok", "no-commit", "build-fail", "no-repro", "timeout", "no-input")
MIN_FREE_BYTES = 3 * 1024 ** 3
DEFAULT_TIMEOUT = 300
MAX_LOG = triage_gt.MAX_LOG
LABEL_DATE = "2026-12-10"
CASE_MODULE_PREFIX = {"keyorix": "github.com_keyorixhq_keyorix_", "dashdiag": "github.com_keyorixhq_dashdiag_"}


class BuildError(Exception):
    pass


# ---- inputs ---------------------------------------------------------------------------------------

def read_tsv(path):
    with open(path, encoding="utf-8") as f:
        lines = [ln.rstrip("\n") for ln in f if ln.strip()]
    head = lines[0].split("\t")
    out = []
    for ln in lines[1:]:
        cells = ln.split("\t")
        cells += [""] * (len(head) - len(cells))
        out.append(dict(zip(head, cells)))
    return out


def read_inventory(path):
    """Headerless TSV: id, found, module, scope, issue ('-' = none), repro.private_path."""
    out = []
    with open(path, encoding="utf-8") as f:
        for ln in f:
            c = ln.rstrip("\n").split("\t")
            if len(c) < 5 or not c[0]:
                continue
            c += [""] * (6 - len(c))
            out.append({"id": c[0], "found": c[1], "module": c[2], "scope": c[3],
                        "issue": None if c[4] in ("-", "") else c[4], "private_path": c[5]})
    return out


def load_issues(path):
    if not path:
        return {}
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    return {str(k): v for k, v in d.items() if isinstance(v, str)}


# ---- commit choice --------------------------------------------------------------------------------

_MARKER = re.compile(r"Reproduce on a checkout at this commit", re.I)
_SHA = re.compile(r"\b([0-9a-f]{7,40})\b")


def extract_commit(body):
    """The commit named by the line 'Reproduce on a checkout at this commit' in an intake issue's opening post.
    Looks on the marker line and the few lines after it (the commit may follow the colon or sit in the code
    fence). Returns a hex string or None. A hex word needs at least one digit and one letter-or-digit mix that
    a plain English word cannot have ('deadbeef' counts, 'defaced' does not carry a digit and is rejected
    unless it is 40 long)."""
    if not isinstance(body, str):
        return None
    lines = body.splitlines()
    for i, ln in enumerate(lines):
        if _MARKER.search(ln):
            for cand in lines[i:i + 6]:
                if "go test" in cand:
                    continue
                for m in _SHA.finditer(cand):
                    s = m.group(1)
                    if len(s) == 40 or re.search(r"\d", s):
                        return s
            return None
    return None


def git(repo, *args, timeout=120):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, timeout=timeout)


def approx_commit(repo, found, ref="origin/main"):
    """Last commit on `ref` before 00:00 UTC of the day AFTER `found`."""
    d = datetime.date.fromisoformat(found) + datetime.timedelta(days=1)
    r = git(repo, "rev-list", "-1", "--before=%s 00:00:00 +0000" % d.isoformat(), ref)
    sha = r.stdout.strip()
    return sha if r.returncode == 0 and sha else None


def choose_commit(rec, issues, repo):
    """Return (commit|None, basis). exact when the intake issue names one that exists in `repo`."""
    if rec.get("issue") and rec["issue"] in issues:
        sha = extract_commit(issues[rec["issue"]])
        if sha:
            if repo:
                r = git(repo, "rev-parse", "--verify", "--quiet", sha + "^{commit}")
                if r.returncode == 0:
                    return r.stdout.strip(), "exact"
            return sha, "exact"   # named but not in this clone: replay reports no-commit
    commit = approx_commit(repo, rec["found"]) if repo else None
    return commit, "approx"


# ---- stored input ---------------------------------------------------------------------------------

def resolve_stored_input(private_root, rel, function):
    """Locate the stored input file. The inventory path may be a file, the <Func> directory, or a prefix
    cut short (the shipped inventory is cut at 70 characters). Returns (path|None, note)."""
    if not rel or rel.startswith(("none", "upstream:", "harnesses/")) or " " in rel:
        return None, "no stored input path"
    cur = private_root
    for p in rel.split("/"):
        nxt = os.path.join(cur, p)
        if os.path.exists(nxt):
            cur = nxt
            continue
        try:
            cands = sorted(d for d in os.listdir(cur) if d.startswith(p))
        except OSError:
            return None, "directory missing: %s" % cur
        if len(cands) != 1:
            return None, "path component %r matches %d entries" % (p, len(cands))
        cur = os.path.join(cur, cands[0])
    if os.path.isdir(cur) and function and os.path.basename(cur) != function \
            and os.path.isdir(os.path.join(cur, function)):
        cur = os.path.join(cur, function)
    if os.path.isfile(cur):
        return cur, "file"
    files = []
    for dp, _dn, fn in os.walk(cur):
        files += [os.path.join(dp, x) for x in fn if not x.startswith(".")]
    files.sort()
    if not files:
        return None, "no file under the stored directory"
    return files[0], "%d file(s) under the stored directory, first in sorted order used" % len(files)


def function_of(rec, functions, stored_dir_name=None):
    f = functions.get(rec["id"])
    if f:
        return f
    if stored_dir_name and stored_dir_name.startswith("Fuzz"):
        return stored_dir_name
    return None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def package_dir(worktree, module, rel):
    """'crashers/<project>/github.com_keyorixhq_keyorix_internal_connect/<Func>/...' -> 'internal/connect'.
    Directory names with underscores are ambiguous ('_' = '/' or part of a name), so each split is checked
    against the checked-out tree. Returns a relative dir or None."""
    parts = rel.split("/")
    if len(parts) < 3:
        return None
    prefix = None
    for mod, pre in CASE_MODULE_PREFIX.items():
        if parts[2].startswith(pre):
            prefix = pre
    if prefix is None:
        return None
    rest = parts[2][len(prefix):]

    def walk(base, tokens):
        if not tokens:
            return base if base and os.path.isdir(os.path.join(worktree, base)) else None
        for n in range(len(tokens), 0, -1):
            seg = "_".join(tokens[:n])
            cand = os.path.join(base, seg) if base else seg
            if os.path.isdir(os.path.join(worktree, cand)):
                r = walk(cand, tokens[n:])
                if r:
                    return r
        return None
    return walk("", rest.split("_")) if rest else "."


# ---- disk guard -----------------------------------------------------------------------------------

def free_bytes(path):
    return shutil.disk_usage(path).free


def disk_guard(paths, need=MIN_FREE_BYTES, free_fn=None):
    free_fn = free_fn or free_bytes
    for p in paths:
        os.makedirs(p, exist_ok=True)
        if free_fn(p) < need:
            raise BuildError("refusing to start: less than %.1f GiB free on %s" % (need / 1024 ** 3, p))


# ---- scrubbing ------------------------------------------------------------------------------------

_HEXRUN = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}[ :,]?){16,}(?![0-9A-Za-z])")
_HASHPFX = re.compile(r"sha256:[0-9a-f]{64}")
_FUZZV1 = re.compile(r"go test fuzz v1")
_QUOTED = re.compile(r'"[^"\n]*"|`[^`\n]*`|\'[^\'\n]+\'')


def scrub_log(text):
    """Repo scrubber (fz_scrub.scrub: fuzz-v1 header lines, quoted literals, short hex tokens outside stack
    frames, 160-char cap), plus: any line with a quoted literal (also single-quoted), a `go test fuzz v1` block
    (header and the lines after it up to a blank line), or a hex run of 16+ bytes that is not a `sha256:` hash.
    The last 4000 characters are kept, on a line boundary."""
    out, skipping = [], False
    for ln in text.splitlines():
        if _FUZZV1.search(ln):
            skipping = True
            continue
        if skipping:
            if ln.strip() == "":
                skipping = False
            continue                      # a fuzz-v1 file body line
        if _QUOTED.search(ln):
            continue
        probe = _HASHPFX.sub("", ln)
        if _HEXRUN.search(probe) or re.search(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])", probe):
            continue
        out.append(ln)
    kept = fz_scrub.scrub("\n".join(out))
    if len(kept) > MAX_LOG:
        kept = kept[-MAX_LOG:]
        kept = kept[kept.find("\n") + 1:] if "\n" in kept else kept
    return kept


_ORACLE = [re.compile(r"\bO\d+/[A-Za-z0-9_.-]+"), re.compile(r"\boracle:\s*([A-Za-z0-9_.-]+)", re.I),
           re.compile(r"\b(BOUNDED-WORK|amplification regression)\b")]
_BUDGET = re.compile(r"\b([A-Za-z][A-Za-z0-9_]*(?:budget|ceiling|limit|bytes|factor|ratio|max|ops|ms|ns))\s*[=:]\s*"
                     r"(\d+(?:\.\d+)?)\b", re.I)


def parse_oracle(log, function):
    for pat in _ORACLE:
        m = pat.search(log)
        if m:
            return m.group(m.lastindex or 0)
    return function


def parse_budget(log):
    out = {}
    for m in _BUDGET.finditer(log):
        v = float(m.group(2))
        out.setdefault(m.group(1), int(v) if v == int(v) else v)
    return out


# ---- replay ---------------------------------------------------------------------------------------

def classify_run(rc, output, timed_out):
    if timed_out:
        return "timeout"
    if re.search(r"\[build failed\]|\[setup failed\]|cannot find (package|module)|no Go files|"
                 r"go: (updates to go\.mod|errors parsing)|undefined: |missing go\.sum|"
                 r"no required module", output):
        return "build-fail"
    if rc == 0 or re.search(r"no tests to run", output):
        return "no-repro"
    if re.search(r"^\s*--- FAIL|^panic:|^fatal error:|\npanic:|\bFAIL\b", output, re.M):
        return "ok"
    return "build-fail"


def run_go_test(wt, pkg, func, hashname, gocache, timeout):
    env = dict(os.environ, GOFLAGS=os.environ.get("GOFLAGS", ""), GOCACHE=gocache, GOMAXPROCS="2")
    cmd = ["nice", "-n", "10", "go", "test", "-count=1", "-run", "^%s$/^%s$" % (func, hashname), "./" + pkg]
    p = subprocess.Popen(cmd, cwd=wt, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         errors="replace", start_new_session=True)
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out, False
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, _ = p.communicate()
        return -9, out or "", True


def append_meta(path, rec):
    line = json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def read_meta(path):
    """Latest line per id wins."""
    out = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for ln in f:
                if ln.strip():
                    d = json.loads(ln)
                    out[d["id"]] = d
    return out


def replay_one(rec, args, functions, issues, repos):
    """Returns the side-file record. Never contains input bytes; log_scrubbed is scrubbed output."""
    repo = repos.get(module_family(rec))
    meta = {"id": rec["id"], "created": rec["found"], "module": rec["module"], "status": None,
            "commit": None, "commit_basis": None, "input_hash": None, "function": None, "package": None,
            "detail": "", "log_scrubbed": ""}
    stored, note = resolve_stored_input(args.private_root, rec["private_path"], functions.get(rec["id"]))
    if not stored:
        meta.update(status="no-input", detail=note)
        return meta
    meta["function"] = function_of(rec, functions, os.path.basename(os.path.dirname(stored)))
    if not meta["function"]:
        meta.update(status="no-input", detail="function name unknown (give it in the functions file)")
        return meta
    meta["input_hash"] = "sha256:" + sha256_file(stored)
    meta["detail"] = note
    if not repo or not os.path.isdir(repo):
        meta.update(status="no-commit", detail="no checkout for module %s" % rec["module"])
        return meta
    commit, basis = choose_commit(rec, issues, repo)
    meta.update(commit=commit, commit_basis=basis)
    if not commit or git(repo, "cat-file", "-e", commit + "^{commit}").returncode != 0:
        meta.update(status="no-commit", detail="commit %s not in the checkout" % commit)
        return meta
    base = args.workdir
    disk_guard([base, args.gocache], free_fn=args.free_fn)
    wt = os.path.join(tempfile.mkdtemp(prefix="gtsnap-", dir=base), "wt")
    gocache = tempfile.mkdtemp(prefix="gocache-", dir=args.gocache)
    added = False
    try:
        r = git(repo, "worktree", "add", "--detach", wt, commit, timeout=600)
        if r.returncode != 0:
            meta.update(status="no-commit", detail="git worktree add failed")
            return meta
        added = True
        rel = rec["private_path"]
        pkg = package_dir(wt, rec["module"], rel)
        if not pkg:
            meta.update(status="build-fail", detail="package directory not found in the tree at the commit")
            return meta
        meta["package"] = pkg
        hashname = meta["input_hash"].split(":", 1)[1]
        seed_dir = os.path.join(wt, pkg, "testdata", "fuzz", meta["function"])
        os.makedirs(seed_dir, exist_ok=True)
        shutil.copyfile(stored, os.path.join(seed_dir, hashname))
        rc, out, timed_out = run_go_test(wt, pkg, meta["function"], hashname, gocache, args.timeout)
        status = classify_run(rc, out, timed_out)
        meta["status"] = status
        if status in ("build-fail", "timeout"):
            meta["detail"] += "; tail: " + scrub_log(out)[-300:].replace("\n", " | ")
        meta["log_scrubbed"] = scrub_log(out) if status == "ok" else ""
        if status == "ok" and not meta["log_scrubbed"].strip():
            meta["log_scrubbed"] = ""
            meta["detail"] += "; failure reproduced but every output line was scrubbed away"
        return meta
    finally:
        if added:
            git(repo, "worktree", "remove", "--force", wt, timeout=600)
        shutil.rmtree(os.path.dirname(wt), ignore_errors=True)
        shutil.rmtree(gocache, ignore_errors=True)
        git(repo, "worktree", "prune")


def module_family(rec):
    """Which checkout: the project dir of the stored path (crashers/<project>/...), else the inventory module."""
    parts = rec.get("private_path", "").split("/")
    if len(parts) > 2 and parts[0] == "crashers" and parts[1] in ("keyorix", "dashdiag"):
        return parts[1]
    return "dashdiag" if rec["module"] == "dashdiag" else "keyorix"


# ---- assemble -------------------------------------------------------------------------------------

def make_case(meta, lab):
    func = meta["function"]
    log = meta.get("log_scrubbed") or ""
    if meta["status"] != "ok" or not log.strip():
        log_excerpt = PLACEHOLDER
        oracle, budget = func, {}
    else:
        log_excerpt = scrub_log(log)
        if not log_excerpt.strip():
            log_excerpt = PLACEHOLDER
        oracle, budget = parse_oracle(log_excerpt, func), parse_budget(log_excerpt)
    snap = {"created": meta["created"], "commit": meta["commit"] or "unknown", "function": func,
            "oracle": oracle, "budget": budget, "log_excerpt": log_excerpt}
    verdict = lab["verdict"] or None
    labels = {"verdict": verdict, "cause": lab["cause"], "label_date": LABEL_DATE,
              "label_source": lab["label_source"], "weak": lab["weak"] == "true", "label_version": 1}
    return {"schema": triage_gt.SCHEMA, "id": meta["id"], "input_hash": meta["input_hash"],
            "snapshot_sha256": triage_gt.snapshot_hash(snap), "snapshot": snap, "labels": labels}


def assemble(meta_path, labels_path, out_path, allow_missing=False):
    meta = read_meta(meta_path)
    labels = {r["id"]: r for r in read_tsv(labels_path)}
    cases, skipped, errs = [], [], []
    for rid in sorted(labels):
        m = meta.get(rid)
        if not m or not m.get("input_hash") or not m.get("function"):
            skipped.append(rid)
            continue
        c = make_case(m, labels[rid])
        for e in triage_gt.validate_case(c):
            errs.append("%s: %s" % (rid, e))
        cases.append(c)
    if errs:
        raise BuildError("validator/leak scan rejected the result (nothing written):\n" + "\n".join(errs))
    if skipped and not allow_missing:
        raise BuildError("no side-file entry with an input hash and a function for: %s "
                         "(use --allow-missing to write the rest; they are NOT in the file)" % ", ".join(skipped))
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for c in cases:
            f.write(json.dumps(c, sort_keys=True, ensure_ascii=False) + "\n")
    triage_gt.load_cases(tmp, allow_synthetic=False)   # final gate: same code `validate --no-synthetic` runs
    os.replace(tmp, out_path)
    return cases, skipped


# ---- commands -------------------------------------------------------------------------------------

def parse_repos(args):
    repos = {}
    if args.repo_root:
        for n in ("keyorix", "dashdiag"):
            p = os.path.join(args.repo_root, n)
            if os.path.isdir(p):
                repos[n] = p
    for kv in getattr(args, "repo", None) or []:
        k, _, v = kv.partition("=")
        repos[k] = v
    return repos


def load_functions(path):
    if not path or not os.path.exists(path):
        return {}
    return {r["id"]: r["function"] for r in read_tsv(path) if r.get("function")}


def cmd_plan(a):
    inv = read_inventory(a.inventory)
    labels = {r["id"] for r in read_tsv(a.labels)}
    issues = load_issues(a.issues)
    functions = load_functions(a.functions)
    repos = parse_repos(a)
    for rec in inv:
        if rec["id"] not in labels:
            continue
        repo = repos.get(module_family(rec))
        commit, basis = choose_commit(rec, issues, repo)
        stored, note = (None, "private root not given")
        if a.private_root:
            stored, note = resolve_stored_input(a.private_root, rec["private_path"], functions.get(rec["id"]))
        how = "exact (issue #%s)" % rec["issue"] if basis == "exact" else \
            "approx (last origin/main commit before %s 00:00 UTC)" % (
                datetime.date.fromisoformat(rec["found"]) + datetime.timedelta(days=1))
        if rec["issue"] and basis == "approx":
            how += "; issue #%s given but %s" % (rec["issue"], "no commit found in its body" if rec["issue"] in issues
                                                    else "body not in issues.json")
        print("%s\tfunction=%s\tinput=%s (%s)\tcommit=%s\t%s" % (
            rec["id"], functions.get(rec["id"]) or "?", rec["private_path"] or "-", note,
            commit or "?", how))
        if a.write_meta:
            append_meta(a.write_meta, {"id": rec["id"], "status": "planned", "commit": commit,
                                       "commit_basis": basis, "created": rec["found"]})
    return 0


def cmd_replay(a):
    inv = {r["id"]: r for r in read_inventory(a.inventory)}
    issues, functions, repos = load_issues(a.issues), load_functions(a.functions), parse_repos(a)
    rc = 0
    for rid in a.record:
        if rid not in inv:
            print("%s: not in the inventory" % rid, file=sys.stderr)
            rc = 1
            continue
        try:
            meta = replay_one(inv[rid], a, functions, issues, repos)
        except BuildError as e:
            print(str(e), file=sys.stderr)
            return 2
        append_meta(a.meta, meta)
        print("%s\tstatus=%s\tbasis=%s\tcommit=%s\tinput_hash=%s" % (
            rid, meta["status"], meta["commit_basis"], (meta["commit"] or "-")[:12], meta["input_hash"] or "-"))
    return rc


def cmd_assemble(a):
    try:
        cases, skipped = assemble(a.meta, a.labels, a.out, a.allow_missing)
    except BuildError as e:
        print("ASSEMBLE FAILED\n" + str(e), file=sys.stderr)
        return 1
    meta = read_meta(a.meta)
    n_nr = sum(1 for c in cases if c["snapshot"]["log_excerpt"] == PLACEHOLDER)
    n_ap = sum(1 for c in cases if meta[c["id"]].get("commit_basis") == "approx")
    print("wrote %d cases to %s (%d with the no-repro placeholder, %d with commit_basis=approx, %d skipped: %s)" % (
        len(cases), a.out, n_nr, n_ap, len(skipped), ",".join(skipped) or "-"))
    return 0


def cmd_selftest(_a):
    import unittest
    tests = os.path.join(os.path.dirname(HERE), "tests")
    sys.path.insert(0, tests)
    suite = unittest.defaultTestLoader.loadTestsFromName("test_build_snapshots")
    return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="build_snapshots.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--inventory", required=True)
        p.add_argument("--issues", help="issues.json: issue number -> opening-post body")
        p.add_argument("--functions", default=os.path.join(HERE, "gt_functions_v1.tsv"))
        p.add_argument("--repo-root", help="dir holding checkouts named keyorix/ and dashdiag/")
        p.add_argument("--repo", action="append", help="keyorix=PATH or dashdiag=PATH (checkout with origin/main)")
        p.add_argument("--private-root", help="root of the private crasher store")
    p = sub.add_parser("plan")
    common(p)
    p.add_argument("--labels", required=True)
    p.add_argument("--write-meta", help="append planned commit/commit_basis lines to the side file")
    p.set_defaults(fn=cmd_plan)
    p = sub.add_parser("replay")
    common(p)
    p.add_argument("--record", nargs="+", required=True)
    p.add_argument("--meta", default="snapshots-meta.jsonl")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p.add_argument("--workdir", default=os.environ.get("TMPDIR", "/tmp"))
    p.add_argument("--gocache", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "gtsnap-gocache"))
    p.set_defaults(fn=cmd_replay, free_fn=None)
    p = sub.add_parser("assemble")
    p.add_argument("--meta", required=True)
    p.add_argument("--labels", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--allow-missing", action="store_true")
    p.set_defaults(fn=cmd_assemble)
    p = sub.add_parser("selftest")
    p.set_defaults(fn=cmd_selftest)
    a = ap.parse_args(argv)
    if a.cmd == "replay":
        for d in (a.workdir, a.gocache):
            os.makedirs(d, exist_ok=True)
        if not a.private_root:
            ap.error("replay needs --private-root")
        try:
            disk_guard([a.workdir, a.gocache])
        except BuildError as e:
            print(str(e), file=sys.stderr)
            return 2
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
