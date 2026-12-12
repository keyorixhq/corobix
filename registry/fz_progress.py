"""fz.py progress: re-run each record's reproducer against the latest upstream version.

Standard library only. Output is limited to ids, versions and results; go output is
scrubbed (fz_scrub) before it is classified and is never printed.

go-test kind (progression.track: "release" = module @latest, default; "default-branch" = newest
pseudo-version of main/master, for modules whose newest release equals the affected version):
control run on the affected version FIRST (must still fail), then the run
on the latest version. A failed control means harness rot: nothing else is concluded.
script kind: exit 0 = not reproduced, 2 = reproduced, anything else = error.
"""
import datetime as dt, json, os, re, shutil, subprocess, tempfile

import fz_scrub
from fz_intake import notify

NOT_REPRO, STILL, NOT_RUN = "not reproduced", "still present", "not run"


def go_env():
    env = dict(os.environ)
    env.setdefault("GOTOOLCHAIN", "local")
    env["GOFLAGS"] = "-mod=mod"
    env["GOWORK"] = "off"  # a library that ships a go.work rejects -mod=mod in workspace mode
    return env


def sh(cmd, cwd, timeout=600, env=None):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env or go_env(), capture_output=True, text=True,
                           errors="replace", timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except OSError as e:
        return 127, "", str(e)


def expand(path):
    base = os.environ.get("FZ_PROJ")
    if base and path.startswith("~/proj/"):
        return os.path.join(base, path[len("~/proj/"):])
    return os.path.expanduser(path)


def resolve(work, module, query):
    """`go mod download -json module@query` -> (version, dir) or (None, error)."""
    rc, out, err = sh(["go", "mod", "download", "-json", "%s@%s" % (module, query)], work)
    try:
        j = json.loads(out)
    except ValueError:
        return None, "download failed"
    if j.get("Error") or not j.get("Dir"):
        return None, "download failed"
    return j["Version"], j["Dir"]


def branch_version(work, module, branch=None):
    """Newest pseudo-version of the default branch (tries main, then master)."""
    for q in ([branch] if branch else ["main", "master"]):
        v, _ = resolve(work, module, q)
        if v:
            return v
    return None


def latest_version(work, module):
    rc, out, err = sh(["go", "list", "-m", "-json", "%s@latest" % module], work)
    try:
        return json.loads(out)["Version"]
    except (ValueError, KeyError):
        return None


def _core(v):
    m = re.match(r"v(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+.*)?$", v or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))), (m.group(4) or "")[1:]


def _pre_key(pre):
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split(".")]


def newer_prerelease(work, module, latest):
    """Newest tagged pre-release whose version core is above `latest` (`@latest` never returns one while a
    stable release exists, so a fix that ships as v1.24.1-beta.1 is invisible to the release track)."""
    rc, out, err = sh(["go", "list", "-m", "-versions", "-json", module], work)
    try:
        versions = json.loads(out).get("Versions") or []
    except ValueError:
        return None
    base = _core(latest)
    cands = []
    for v in versions:
        c = _core(v)
        if c and c[1] and base and c[0] > base[0]:
            cands.append((c[0], _pre_key(c[1]), v))
    return max(cands, key=lambda t: (t[0], t[1]))[2] if cands else None


def release_date(work, module, version):
    """Publication date (YYYY-MM-DD) of module@version as the proxy reports it, or None."""
    rc, out, err = sh(["go", "list", "-m", "-json", "%s@%s" % (module, version)], work)
    try:
        return json.loads(out)["Time"][:10]
    except (ValueError, KeyError, TypeError):
        return None


def predates_fix(res, fixed):
    """True when the latest release was published before dates.fixed: the fix cannot be in it yet
    (dates.fixed is when the fix merged upstream, not when a release carrying it shipped)."""
    rel = res.get("latest_released")
    return bool(rel and fixed and rel < str(fixed)[:10])


_STEP = re.compile(r"^\s*--- (PASS|FAIL|SKIP): ([\w./#-]+)")


def steps_of(text):
    """Test names and pass/fail only, from (scrubbed) `go test -v` output."""
    return [(m.group(2), m.group(1)) for m in map(_STEP.match, text.splitlines()) if m]


def run_test(work, src_dir, p, tag):
    """Copy a module tree (module cache is read-only), drop the reproducer in, run it.
    `progression.expect` says what a defect looks like: "fail" (default) = the test fails
    while the defect is present; "match" = the scrubbed test output contains one of the
    class-level patterns in `progression.match` (pass or fail of the test is irrelevant).
    Returns (result, note, steps, matched) with result in reproduced | not reproduced | error: <why>;
    matched = the class-level patterns that matched (match mode only)."""
    dst = os.path.join(work, tag)
    shutil.copytree(src_dir, dst, symlinks=True)
    os.chmod(dst, os.stat(dst).st_mode | 0o700)
    for dp, dns, fns in os.walk(dst):
        for n in dns + fns:
            fp = os.path.join(dp, n)
            if not os.path.islink(fp):
                os.chmod(fp, os.stat(fp).st_mode | 0o700)
    pkg = p.get("package", ".")
    pdir = os.path.normpath(os.path.join(dst, pkg))
    os.makedirs(pdir, exist_ok=True)
    tf = expand(p["test_file"])
    if not os.path.isfile(tf):
        return "error: test file missing", "", [], []
    shutil.copyfile(tf, os.path.join(pdir, os.path.basename(tf)))
    rc, out, err = sh(["go", "test", "-v", "-count=1", "-timeout", "300s",
                       "-run", "^(%s)$" % p["test_name"], "." if pkg in (".", "") else "./" + pkg.strip("/")],
                      dst, 900)
    text = fz_scrub.scrub(out + "\n" + err)
    steps = steps_of(text)
    if rc == 0 and "no tests to run" in text:
        return "error: test not found", "", steps, []
    cls, sub = fz_scrub.classify(text)
    if rc != 0 and cls == "harness-error":
        return "error: build or setup failed", "", steps, []
    if p.get("expect", "fail") == "match":
        hit = [pat for pat in p.get("match", []) if re.search(pat, text)]
        if not hit:
            return NOT_REPRO, "", steps, []
        return "reproduced", "matched: " + " | ".join(hit), steps, hit
    if rc == 0:
        return NOT_REPRO, "", steps, []
    return "reproduced", cls + ("/" + sub if sub else ""), steps, []


def check_gotest(p, prerelease=False):
    work = tempfile.mkdtemp(prefix="fz-progress-")
    try:
        with open(os.path.join(work, "go.mod"), "w") as f:
            f.write("module fzprobe\n\ngo 1.21\n")
        mod = p["module"]
        track = p.get("track", "release")
        lv = branch_version(work, mod, p.get("branch")) if track == "default-branch" \
            else latest_version(work, mod)
        if not lv:
            return {"latest_version": None, "control_version": None, "control_result": NOT_RUN,
                    "latest_result": "error: cannot resolve latest", "note": "latest version lookup failed (track=%s)" % track}
        av, adir = resolve(work, mod, p["affected_version"])
        if not av:
            return {"latest_version": lv, "control_version": None, "control_result": "error: cannot fetch affected",
                    "latest_result": NOT_RUN, "note": "affected version download failed"}
        ctl, cnote, csteps, cmatch = run_test(work, adir, p, "control")
        res = {"latest_version": lv, "control_version": av, "control_result": ctl,
               "_steps": {"control": csteps}, "_matched": {"control": cmatch}}
        if ctl != "reproduced":
            res.update(latest_result=NOT_RUN, note="inconclusive: control failed (%s)" % ctl)
            return res
        if lv == av:
            res.update(latest_result=STILL, note="latest equals affected version; control %s" % cnote)
            return res
        res["latest_released"] = release_date(work, mod, lv)
        lver, ldir = resolve(work, mod, lv)
        if not lver:
            res.update(latest_result="error: cannot fetch latest", note="latest download failed")
            return res
        out, lnote, lsteps, lmatch = run_test(work, ldir, p, "latest")
        res["_steps"]["latest"] = lsteps
        res["_matched"]["latest"] = lmatch
        if out == "reproduced":
            res.update(latest_result=STILL, note="control reproduced (%s); latest reproduced (%s)" % (cnote, lnote))
            if prerelease:
                pv = newer_prerelease(work, mod, lv)
                pver, pdir = resolve(work, mod, pv) if pv else (None, None)
                if pver:
                    pout, pnote, _, _ = run_test(work, pdir, p, "prerelease")
                    res["prerelease"] = {"version": pver, "result": pout}
        elif out == NOT_REPRO:
            res.update(latest_result=NOT_REPRO, note="control reproduced (%s); latest passes" % cnote)
        else:
            res.update(latest_result=out, note="latest run error")
        return res
    finally:
        # module-cache copies are writable temp copies; just remove them
        shutil.rmtree(work, ignore_errors=True)


def check_script(p):
    path = expand(p["script"])
    if not os.path.isfile(path):
        return {"latest_version": None, "control_version": "n/a (script)", "control_result": "n/a (script)",
                "latest_result": "error: script missing", "note": "script not found"}
    rc, out, err = sh(["bash", path], None, 1200, dict(os.environ))
    m = re.search(r"\bv\d+\.\d+\.\d+[\w.+-]*", out + err)
    ver = m.group(0) if m else "latest"
    res = {"latest_version": ver, "control_version": "n/a (script)", "control_result": "n/a (script)"}
    if rc == 0:
        res.update(latest_result=NOT_REPRO, note="script exit 0")
    elif rc == 2:
        res.update(latest_result=STILL, note="script exit 2 (reproduced)")
    else:
        res.update(latest_result="error: exit %d" % rc, note="script exit %d" % rc)
    return res


def exemption_hint(r):
    """One line naming our own code that exists only because of this defect (record `exemptions`)."""
    parts = ["%s %s%s" % (e["repo"], e["path"], ":" + e["symbol"] if e.get("symbol") else "")
             for e in r.get("exemptions") or []]
    return "remove the exemptions tagged %s: %s" % (r["id"], "; ".join(parts)) if parts else ""


def wants_prerelease(r):
    """Probe pre-releases only where a fix is known to be on its way: a merged fix PR, or exemptions waiting."""
    return bool(r.get("exemptions")) or any(p.get("state") == "MERGED" for p in r.get("fix_prs") or [])


def run(fz, a):
    if not a.id and not a.all:
        print("progress needs --id KFZ-... or --all")
        return 2
    recs = fz.load()
    sel = [r for r in recs if r.get("disposition") == "active" and r.get("progression")
           and (a.all or r["id"] == a.id)]
    if a.id and not sel:
        print("%s: no active record with a progression block" % a.id)
        return 2
    print("mode: %s" % ("apply" if a.apply else "dry-run"))
    alerts = 0
    for r in sel:
        p = r["progression"]
        ca = (p.get("last") or {}).get("checked_at")
        if a.max_age_days is not None and ca and (fz.today() - fz.d(ca)).days < a.max_age_days:
            print("%s skipped (checked %s)" % (r["id"], ca))
            continue
        res = check_script(p) if p["kind"] == "script" else check_gotest(p, prerelease=wants_prerelease(r))
        res["checked_at"] = fz.today().isoformat()
        steps = res.pop("_steps", {})
        matched = res.pop("_matched", {})
        print("%s %s affected=%s latest=%s control=%s latest_result=%s" % (
            r["id"], p.get("module", "-"), p.get("affected_version", "-"), res.get("latest_version"),
            res["control_result"], fz.latest_label(res)))
        if a.show_control_output:
            for tag in ("control", "latest"):
                for name, status in steps.get(tag, []):
                    print("  %s: %s %s" % (tag, name, status))
                for pat in matched.get(tag, []):
                    print("  %s: matched pattern: %s" % (tag, pat))
                if tag in steps and not steps[tag]:
                    print("  %s: (no test results: %s)" % (tag, res["control_result"] if tag == "control" else res["latest_result"]))
        lr, fixed = res["latest_result"], r["dates"].get("fixed")
        msgs = []
        if lr == STILL and fixed and res.get("latest_version") != res.get("control_version") and predates_fix(res, fixed):
            msgs.append("%s: latest release %s (%s) predates the fix (dates.fixed=%s); waiting for a release that carries it"
                        % (r["id"], res.get("latest_version"), res.get("latest_released"), fixed))
        elif lr == STILL and fixed and res.get("latest_version") != res.get("control_version"):
            msgs.append("ALERT %s: reproduced again at %s after dates.fixed=%s" % (r["id"], res.get("latest_version"), fixed))
            alerts += 1
        if lr == NOT_REPRO and not fixed:
            m = ("%s: not reproduced at %s. Verify manually, then: fz.py set %s dates.fixed='\"%s\"' ; add a regression test"
                 % (r["id"], res.get("latest_version"), r["id"], fz.today().isoformat()))
            hint = exemption_hint(r)
            msgs.append(m + (" ; " + hint if hint else ""))
        pre, was = res.get("prerelease"), (p.get("last") or {}).get("prerelease") or {}
        if pre and pre["result"] == NOT_REPRO and lr == STILL and pre["version"] != was.get("version"):
            hint = exemption_hint(r)
            msgs.append("%s: not reproduced at pre-release %s (release %s still affected). The fix is shipping; wait for the stable "
                        "release or bump to the pre-release%s" % (r["id"], pre["version"], res.get("latest_version"),
                                                                    " ; then " + hint if hint else ""))
        for m in msgs:
            print(m)
            if a.apply and not a.no_notify:
                notify(m, target=r["id"], cls="progress")
        if a.apply:
            p["last"] = res
            fz.save(r)
    return 2 if alerts else 0
