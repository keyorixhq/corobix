#!/usr/bin/env python3
"""Verify the registry-derived Go Magma rows (stdlib only; reads git and the registry clone, writes nothing).

Usage:
  verify_registry_rows.py --registry DIR --cache DIR [--p169 FILE] [--repo DIR] [--never-rows FILE]
                          [--also-scan FILE ...] [--selftest]

  --registry     clone of keyorixhq/fuzz-corpus (read-only)
  --cache        directory with the bare clones used by build_registry_rows.py (owner__name.git)
  --p169         candidates.tsv of PR #169 (default: git show origin/go-magma-1/manifest:... in --repo)
  --repo         checkout of this repository (default: the checkout this file is in)
  --never-rows   file OUTSIDE the repository with registry ids that must not appear in any committed file
  --also-scan    extra file scanned as if it were committed (used by the red proof)
  --selftest     plant a registry crasher and a hex blob in temporary files and require the checks to fail

Checks (each failure is one line starting with FAIL; exit 1 when any):
  ids            every registry_id exists in the registry; row ids and registry ids are unique; files line up
  rule           each row's registry record fits SELECTION-REGISTRY.md (scope, disposition, fixed, public proof)
  git            fix and parent hashes resolve; parent is fix^1; fix is on the default branch where claimed;
                 the release tag contains the fix; fix dates and the post-cutoff flag agree with git
  eligibility    eligibility and its reason follow from the evidence columns (re-derived, not trusted)
  duplicates     every row sharing an advisory/issue id or fix commit with a #169 row is marked duplicate
  controls       control set re-derived from the registry; sha256 of each input resolves; public seeds resolve
  content        no committed file equals a registry crasher (sha256), none contains its bytes, no long hex or
                 base64 blob; registry ids in committed files are only those of rows, controls and status
"""
import argparse, base64, csv, hashlib, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CUTOFF = "2026-07-01"
REASONS = {"no-release-yet", "hold-requested", "hold-unknown", "no-public-evidence", "fix-unresolved"}
KFZ = re.compile(r"KFZ-\d{4}-\d{3}")
FAILS = []


def fail(check, msg):
    FAILS.append(f"FAIL {check}: {msg}")


def tsv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def git(gitdir, *args):
    p = subprocess.run(["git", "--git-dir", gitdir, *args], capture_output=True, text=True, errors="replace")
    return p.returncode, p.stdout.strip()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def clone_of(cache, url):
    m = re.match(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?$", url)
    return os.path.join(cache, f"{m.group(1)}__{m.group(2)}.git") if m else ""


def load_registry(reg):
    recs = {}
    d = os.path.join(reg, "registry", "findings")
    for fn in sorted(os.listdir(d)):
        if fn.startswith("KFZ-") and fn.endswith(".json"):
            with open(os.path.join(d, fn)) as f:
                j = json.load(f)
            recs[j["id"]] = j
    return recs


def has_public_proof(rec):
    return (any(a.get("visibility") == "public" for a in rec.get("advisory", []) or [])
            or bool(rec.get("public_proof")) or bool(rec.get("fix_prs")))


def blob_findings(text, allow_sha_cols=()):
    """Long hex runs and base64-looking tokens. A 40-hex token is a git commit id and is allowed;
    a 64-hex token is allowed only in columns named input_sha256."""
    out = []
    for tok in re.split(r"[\s,;|]+", text):
        if re.fullmatch(r"[0-9a-fA-F]{41,}", tok) and not (len(tok) == 64 and tok in allow_sha_cols):
            out.append(f"hex run of {len(tok)}")
        elif (len(tok) >= 48 and re.fullmatch(r"[A-Za-z0-9+/=]+", tok) and tok.count("/") <= 2
              and re.search(r"\d", tok) and re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok)):
            try:
                base64.b64decode(tok + "=" * (-len(tok) % 4), validate=False)
                out.append(f"base64-looking token of {len(tok)}")
            except Exception:
                pass
    return out


def tracked_files(repo):
    p = subprocess.run(["git", "-C", repo, "ls-files", "-z"], capture_output=True, text=True)
    return [os.path.join(repo, f) for f in p.stdout.split("\0") if f]


def crasher_index(reg):
    """size -> {sha256: path} of every crash input the registry lists in registry/index/crashers.json
    (a key is a file or a directory of inputs). Empty files are ignored."""
    with open(os.path.join(reg, "registry", "index", "crashers.json")) as f:
        keys = list(json.load(f))
    paths = []
    for k in keys:
        p = os.path.join(reg, k)
        if os.path.isdir(p):
            for dp, _, fs in os.walk(p):
                paths += [os.path.join(dp, fn) for fn in fs]
        elif os.path.isfile(p):
            paths.append(p)
    by_size, contents = {}, []
    for p in paths:
        if os.path.islink(p):
            continue
        sz = os.path.getsize(p)
        if sz == 0:
            continue
        by_size.setdefault(sz, {})[sha256(p)] = os.path.relpath(p, reg)
        if 24 <= sz <= 1 << 16:
            contents.append((os.path.relpath(p, reg), open(p, "rb").read()))
    return by_size, contents


def check_content(files, by_size, contents, scan_dirs, sha_cols, allowed_ids, never_ids):
    for p in files:
        try:
            sz = os.path.getsize(p)
        except OSError:
            continue
        if sz in by_size and sha256(p) in by_size[sz]:
            fail("content", f"{os.path.basename(p)} is byte-identical to registry crasher {by_size[sz][sha256(p)]}")
    for p in files:
        if not any(p.startswith(d) for d in scan_dirs):
            continue
        try:
            data = open(p, "rb").read()
        except OSError:
            continue
        for rel, blob in contents:
            if blob in data:
                fail("content", f"{os.path.basename(p)} contains the bytes of registry crasher {rel}")
        text = data.decode("utf-8", "replace")
        for f in blob_findings(text, sha_cols):
            fail("content", f"{os.path.basename(p)}: {f}")
        for i in sorted(set(KFZ.findall(text))):
            if i in never_ids:
                fail("content", f"{os.path.basename(p)} names an id that must not appear")
            elif i not in allowed_ids:
                fail("content", f"{os.path.basename(p)} names registry id {i}, which is not a row, control or status entry")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", required=True)
    ap.add_argument("--cache", required=True)
    ap.add_argument("--p169")
    ap.add_argument("--repo", default=os.path.abspath(os.path.join(HERE, "..", "..", "..")))
    ap.add_argument("--never-rows")
    ap.add_argument("--also-scan", action="append", default=[])
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()

    recs = load_registry(a.registry)
    by_size, contents = crasher_index(a.registry)
    never = set()
    if a.never_rows:
        never = set(KFZ.findall(open(a.never_rows).read()))
    if a.selftest:
        return selftest(a, by_size, contents)

    rows = tsv(os.path.join(HERE, "candidates-registry.tsv"))
    extra = {e["id"]: e for e in tsv(os.path.join(HERE, "registry-extra.tsv"))}
    ctrl = tsv(os.path.join(HERE, "negative-controls.tsv"))
    status = tsv(os.path.join(HERE, "dashdiag-status.tsv"))

    # ids
    rids = [r["id"] for r in rows]
    if len(set(rids)) != len(rids):
        fail("ids", "duplicate row id")
    if set(rids) != set(extra):
        fail("ids", "candidates-registry.tsv and registry-extra.tsv have different ids")
    regids = [extra[i]["registry_id"] for i in rids if i in extra]
    if len(set(regids)) != len(regids):
        fail("ids", "a registry id is used by two rows")
    for i in regids + [c["registry_id"] for c in ctrl] + [s["registry_id"] for s in status]:
        if i not in recs:
            fail("ids", f"{i} is not in the registry")

    # p169
    p169 = a.p169
    toks169, fix169, hdr169 = {}, {}, None
    if not p169:
        p = subprocess.run(["git", "-C", a.repo, "show", "origin/go-magma-1/manifest:experiments/go-magma/candidates.tsv"],
                           capture_output=True, text=True)
        if p.returncode == 0:
            tmp = tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False)
            tmp.write(p.stdout); tmp.close(); p169 = tmp.name
    if p169:
        t = tsv(p169)
        hdr169 = list(t[0].keys())
        for r in t:
            for tok in re.split(r"[,\s]+", r["ref_ids"]):
                if tok:
                    toks169.setdefault(tok.lower(), r["id"])
            if r["fix_commit"]:
                fix169[r["fix_commit"]] = r["id"]
        if rows and list(rows[0].keys()) != hdr169:
            fail("ids", "candidates-registry.tsv columns differ from #169 candidates.tsv")
    else:
        fail("duplicates", "#169 candidates.tsv not available (give --p169): duplicates not checkable")

    n_checked = {"A": 0, "B": 0}
    for r in rows:
        e = extra.get(r["id"], {})
        rec = recs.get(e.get("registry_id", ""), {})
        src = "A" if r["source"] == "registry-upstream" else "B"
        n_checked[src] += 1
        # rule
        if r["visibility"] != "undecided" or r["found_by"] != "corobix":
            fail("rule", f"{r['id']}: visibility/found_by")
        if src == "A":
            if rec.get("scope") != "upstream" or rec.get("disposition") != "active":
                fail("rule", f"{r['id']}: registry record is not an active upstream record")
            if not (rec.get("dates") or {}).get("fixed"):
                fail("rule", f"{r['id']}: registry record has no fixed date")
            if not has_public_proof(rec):
                fail("rule", f"{r['id']}: registry record has no public proof")
        else:
            if "dashdiag" not in rec.get("module", ""):
                fail("rule", f"{r['id']}: registry record is not a DashDiag record")
        # git
        gd = clone_of(a.cache, r["repo"])
        if not os.path.isdir(gd):
            fail("git", f"{r['id']}: no clone of {r['repo']} in --cache")
            continue
        fx, pr = r["fix_commit"], r["vulnerable_parent"]
        rc, full = git(gd, "rev-parse", "--verify", f"{fx}^{{commit}}")
        if rc or full != fx:
            fail("git", f"{r['id']}: fix commit does not resolve to itself")
            continue
        rc, par = git(gd, "rev-parse", f"{fx}^1")
        if rc or par != pr:
            fail("git", f"{r['id']}: vulnerable_parent is not fix^1")
        _, cd = git(gd, "show", "-s", "--format=%cs", fx)
        if cd != r["fix_date"]:
            fail("git", f"{r['id']}: fix_date {r['fix_date']} differs from git {cd}")
        if (cd >= CUTOFF) != (r["post_cutoff_2026_06"] == "yes"):
            fail("git", f"{r['id']}: post_cutoff flag disagrees with the fix date")
        on = git(gd, "merge-base", "--is-ancestor", fx, "HEAD")[0] == 0
        if on != r["fix_on_branch"].startswith("yes"):
            fail("git", f"{r['id']}: fix_on_branch disagrees with git")
        tag = e.get("fix_release_tag", "")
        if tag and tag != "none":
            if git(gd, "merge-base", "--is-ancestor", fx, tag)[0] != 0:
                fail("git", f"{r['id']}: tag {tag} does not contain the fix")
        # eligibility (re-derived)
        hold = e.get("hold_requested", "")
        ev = bool(e.get("public_evidence", "").strip())
        if hold == "yes":
            exp = ("not-eligible", "hold-requested")
        elif hold not in ("no", "n/a-own-project"):
            exp = ("not-eligible", "hold-unknown")
        elif not ev:
            exp = ("not-eligible", "no-public-evidence")
        elif tag and tag != "none":
            exp = ("public-eligible", None)
        elif on and not any(re.fullmatch(r"(?:.*/)?v\d+\.\d+\.\d+", t) for t in git(gd, "tag", "--list")[1].split()):
            exp = ("public-eligible", None)
        else:
            exp = ("not-eligible", "no-release-yet")
        if e.get("eligibility") != exp[0]:
            fail("eligibility", f"{r['id']}: {e.get('eligibility')} but the evidence columns give {exp[0]}")
        if exp[1] and e.get("eligibility_reason") != exp[1]:
            fail("eligibility", f"{r['id']}: reason {e.get('eligibility_reason')!r} should be {exp[1]!r}")
        if e.get("eligibility") == "not-eligible" and e.get("eligibility_reason") not in REASONS:
            fail("eligibility", f"{r['id']}: unknown reason")
        # duplicates
        dup = fix169.get(fx) or next((toks169[t.lower()] for t in re.split(r"[,\s]+", r["ref_ids"]) if t.lower() in toks169), "")
        if bool(dup) != (r["status"] == "duplicate") or e.get("duplicate_of", "") != dup:
            fail("duplicates", f"{r['id']}: duplicate marking ({r['status']!r}, {e.get('duplicate_of')!r}) disagrees with #169 ({dup!r})")
        # shared fix commits are listed on both sides
        for s2 in filter(None, e.get("shares_fix_with", "").split(",")):
            if r["id"] not in extra.get(s2, {}).get("shares_fix_with", "").split(","):
                fail("ids", f"{r['id']} lists {s2} in shares_fix_with, not mirrored")
    same = {}
    for r in rows:
        same.setdefault(r["fix_commit"], set()).add(r["id"])
    for fx, ids in same.items():
        for i in ids:
            if set(filter(None, extra[i]["shares_fix_with"].split(","))) != ids - {i}:
                fail("ids", f"{i}: shares_fix_with does not list every row with fix {fx[:12]}")

    # controls
    derived = sorted(i for i, d in recs.items() if "dashdiag" in d.get("module", "") and
                     (d.get("disposition") in ("false-positive", "oracle-too-strict") or d.get("class") in ("false-positive", "oracle-too-strict")))
    if sorted({c["registry_id"] for c in ctrl}) != derived:
        fail("controls", "the control set differs from the false-positive records of the registry")
    dd = clone_of(a.cache, "https://github.com/keyorixhq/dashdiag")
    usable = 0
    sha_cols = set()
    for c in ctrl:
        if c["input_sha256"]:
            sha_cols.add(c["input_sha256"])
            p = os.path.join(a.registry, c["input_registry_path"])
            if not os.path.isfile(p) or sha256(p) != c["input_sha256"]:
                fail("controls", f"{c['control_id']}: input sha256 does not resolve")
        if c["usable_without_private_inputs"] == "yes":
            usable += 1
            p = os.path.join(a.registry, c["input_registry_path"])
            want = subprocess.run(["git", "hash-object", p], capture_output=True, text=True).stdout.strip()
            rc, got = git(dd, "rev-parse", f"{c['public_seed_at']}:{c['public_seed_path']}")
            if rc or got != want:
                fail("controls", f"{c['control_id']}: public seed does not resolve to the same blob")
        elif c["public_seed_path"]:
            fail("controls", f"{c['control_id']}: public seed given but not usable")
        if c["oracle_fix_commit"] and git(dd, "cat-file", "-e", c["oracle_fix_commit"] + "^{commit}")[0] != 0:
            fail("controls", f"{c['control_id']}: oracle fix commit does not resolve")
    # content
    repo = a.repo
    files = tracked_files(repo) + [os.path.abspath(f) for f in a.also_scan]
    scan_dirs = [HERE, os.path.join(repo, "changelog.d", "go-magma-2.md")] + [os.path.abspath(f) for f in a.also_scan]
    allowed = set(regids) | {c["registry_id"] for c in ctrl} | {s["registry_id"] for s in status}
    check_content(files, by_size, contents, scan_dirs, sha_cols, allowed, never)
    represented = allowed
    print(f"rows: {len(rows)} (A {n_checked['A']}, B {n_checked['B']}); controls: {len(ctrl)} rows over "
          f"{len({c['registry_id'] for c in ctrl})} records, {usable} usable without private inputs; "
          f"status entries: {len(status)}")
    print(f"registry records: {len(recs)}; represented in this directory: {len(represented)}; "
          f"not represented (count only): {len(recs) - len(represented)}")
    print(f"files scanned: {len(files)}; registry crasher files indexed: {sum(len(v) for v in by_size.values())}")
    for f in FAILS:
        print(f)
    print("RESULT: " + ("FAIL (%d)" % len(FAILS) if FAILS else "PASS"))
    return 1 if FAILS else 0


def selftest(a, by_size, contents):
    """Plant violations in temporary files; every one must be reported."""
    ok = True
    d = tempfile.mkdtemp(prefix="gmr-selftest-")
    sample = next(iter(sorted(contents, key=lambda c: len(c[1]))), None)
    if sample is None:
        print("selftest: registry has no crasher of at least 24 bytes"); return 2
    planted = os.path.join(d, "planted-crasher.txt")
    open(planted, "wb").write(sample[1])
    FAILS.clear()
    check_content([planted], by_size, contents, [d], set(), set(), set())
    hit1 = any("byte-identical" in f for f in FAILS)
    hit2 = any("contains the bytes" in f for f in FAILS)
    print(f"selftest planted crasher blob: identical-detected={hit1} contains-detected={hit2}")
    blob = os.path.join(d, "planted-hex.txt")
    open(blob, "w").write("sample\t" + "ab" * 70 + "\n")
    FAILS.clear()
    check_content([blob], by_size, contents, [d], set(), set(), set())
    hit3 = any("hex run" in f for f in FAILS)
    b64 = os.path.join(d, "planted-b64.txt")
    open(b64, "w").write("x " + base64.b64encode(os.urandom(90)).decode().replace("/", "A") + "\n")
    FAILS.clear()
    check_content([b64], by_size, contents, [d], set(), set(), set())
    hit4 = any("base64" in f for f in FAILS)
    ids = os.path.join(d, "planted-id.txt")
    open(ids, "w").write("see " + "KFZ-" + "2099-999\n")
    FAILS.clear()
    check_content([ids], by_size, contents, [d], set(), set(), set())
    hit5 = any("2099-999" in f for f in FAILS)
    print(f"selftest hex-blob={hit3} base64-blob={hit4} unknown-id={hit5}")
    ok = hit1 and hit2 and hit3 and hit4 and hit5
    print("SELFTEST: " + ("PASS (every planted violation was reported)" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
