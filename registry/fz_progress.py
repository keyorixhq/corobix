"""fz.py progress: re-run each record's reproducer against the latest upstream version.

Standard library only. Output is limited to ids, versions and results; go output is
scrubbed (fz_scrub) before it is classified and is never printed.

go-test kind: control run on the affected version FIRST (must still fail), then the run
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


def latest_version(work, module):
    rc, out, err = sh(["go", "list", "-m", "-json", "%s@latest" % module], work)
    try:
        return json.loads(out)["Version"]
    except (ValueError, KeyError):
        return None


def run_test(work, src_dir, p, tag):
    """Copy a module tree (module cache is read-only), drop the reproducer in, run it.
    Returns (result, note) with result in reproduced | not reproduced | error: <why>."""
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
        return "error: test file missing", ""
    shutil.copyfile(tf, os.path.join(pdir, os.path.basename(tf)))
    rc, out, err = sh(["go", "test", "-count=1", "-timeout", "300s",
                       "-run", "^(%s)$" % p["test_name"], "." if pkg in (".", "") else "./" + pkg.strip("/")],
                      dst, 900)
    text = fz_scrub.scrub(out + "\n" + err)
    if rc == 0:
        if "no tests to run" in text:
            return "error: test not found", ""
        return NOT_REPRO, ""
    cls, sub = fz_scrub.classify(text)
    if cls == "harness-error":
        return "error: build or setup failed", ""
    return "reproduced", cls + ("/" + sub if sub else "")


def check_gotest(p):
    work = tempfile.mkdtemp(prefix="fz-progress-")
    try:
        with open(os.path.join(work, "go.mod"), "w") as f:
            f.write("module fzprobe\n\ngo 1.21\n")
        mod = p["module"]
        lv = latest_version(work, mod)
        if not lv:
            return {"latest_version": None, "control_version": None, "control_result": NOT_RUN,
                    "latest_result": "error: cannot resolve latest", "note": "latest version lookup failed"}
        av, adir = resolve(work, mod, p["affected_version"])
        if not av:
            return {"latest_version": lv, "control_version": None, "control_result": "error: cannot fetch affected",
                    "latest_result": NOT_RUN, "note": "affected version download failed"}
        ctl, cnote = run_test(work, adir, p, "control")
        res = {"latest_version": lv, "control_version": av, "control_result": ctl}
        if ctl != "reproduced":
            res.update(latest_result=NOT_RUN, note="inconclusive: control failed (%s)" % ctl)
            return res
        if lv == av:
            res.update(latest_result=STILL, note="latest equals affected version; control %s" % cnote)
            return res
        lver, ldir = resolve(work, mod, lv)
        if not lver:
            res.update(latest_result="error: cannot fetch latest", note="latest download failed")
            return res
        out, lnote = run_test(work, ldir, p, "latest")
        if out == "reproduced":
            res.update(latest_result=STILL, note="control reproduced (%s); latest reproduced (%s)" % (cnote, lnote))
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
        res = check_script(p) if p["kind"] == "script" else check_gotest(p)
        res["checked_at"] = fz.today().isoformat()
        print("%s %s affected=%s latest=%s control=%s latest_result=%s" % (
            r["id"], p.get("module", "-"), p.get("affected_version", "-"), res.get("latest_version"),
            res["control_result"], res["latest_result"]))
        lr, fixed = res["latest_result"], r["dates"].get("fixed")
        msgs = []
        if lr == STILL and fixed and res.get("latest_version") != p.get("affected_version"):
            msgs.append("ALERT %s: reproduced again at %s after dates.fixed=%s" % (r["id"], res.get("latest_version"), fixed))
            alerts += 1
        if lr == NOT_REPRO and not fixed:
            msgs.append("%s: not reproduced at %s. Verify manually, then: fz.py set %s dates.fixed='\"%s\"' ; add a regression test"
                        % (r["id"], res.get("latest_version"), r["id"], fz.today().isoformat()))
        for m in msgs:
            print(m)
            if a.apply and not a.no_notify:
                notify(m)
        if a.apply:
            p["last"] = res
            fz.save(r)
    return 2 if alerts else 0
