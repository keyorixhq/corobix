"""fz.py intake --wave1 --latest [--head]: replay each crasher on the newest upstream code.

Pinned replay (fz_wave1.classify_entry) says what Keyorix/DashDiag run. This module asks the
second question: does the same saved input still fail on the latest release (and with --head
on the default branch)? Verdict words, by (pin, latest):

  both          fails on the pin and on latest   -> report candidate
  pin-only      fails on the pin, clean on latest -> fixed upstream: not-reportable,
                                                    note 'fixed in <version>', next action 'bump pin'
  latest-only   clean on the pin, fails on latest -> new on latest, check the harness/pin
  no-repro      clean on both
  latest-error  latest does not build with this harness (API change) -> inconclusive

Network access: `go get <module>@latest` runs in a temp copy of the harness (the checkout is
never modified). Report only: nothing here writes the registry. Like fz_wave1, output is
scrubbed: only module names, versions, verdict words and counts are printed.
"""
import os, re, subprocess

import fz_intake, fz_scrub

LATEST_VERDICTS = ("both", "pin-only", "latest-only", "no-repro", "latest-error")
_REQ = re.compile(r"^\s*(?:require\s+)?([\w.\-/~]+\.[\w.\-/~]+)\s+(v[\w.+\-]+)\s*(//.*)?$")


def target_modules(mod_dir):
    """Third-party direct requires of the harness go.mod (not fuzzcorpus/*, not upstreamwave1/*,
    not `// indirect`): the libraries the harness exists to test."""
    out = []
    try:
        with open(os.path.join(mod_dir, "go.mod")) as f:
            lines = f.read().splitlines()
    except OSError:
        return out
    inblock = False
    for ln in lines:
        t = ln.strip()
        if t.startswith("require ("):
            inblock = True
            continue
        if inblock and t == ")":
            inblock = False
            continue
        if not inblock and not t.startswith("require "):
            continue
        m = _REQ.match(t)
        if not m or "indirect" in (m.group(3) or ""):
            continue
        if m.group(1).startswith(("fuzzcorpus/", "upstreamwave1/")):
            continue
        out.append(m.group(1))
    return out


def _go(args, cwd, env, timeout=600):
    p = subprocess.run(["go"] + args, cwd=cwd, env=env, capture_output=True, text=True,
                       errors="replace", timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def make_prepare(mods, query, found, runner=_go, env=None):
    """prepare() hook for fz_intake.replay: move every target module to `query` ('latest', or a
    branch name tried as main then master). `found` receives {module: resolved version}."""
    env = dict(env or fz_intake.go_env())
    env["GOWORK"] = "off"
    env["GOFLAGS"] = "-mod=mod"

    def prepare(dst):
        for m in mods:
            queries = ["latest"] if query == "latest" else ["main", "master"]
            ok = False
            for q in queries:
                rc, _, _ = runner(["get", "%s@%s" % (m, q)], dst, env)
                if rc == 0:
                    ok = True
                    rc, out, _ = runner(["list", "-m", "-f", "{{.Version}}", m], dst, env)
                    found[m] = out.strip() if rc == 0 else "?"
                    break
            if not ok:
                return "cannot resolve %s@%s" % (m, query)
        return None
    return prepare


def latest_replay(h, fn, entry, query="latest", replay=fz_intake.replay, runner=_go, env=None):
    """Replay once on the given upstream query with waivers off.
    Returns {"state": fails|clean|error, "versions": {module: version}, "sig": str}."""
    mods = target_modules(h["module_dir"])
    found = {}
    if not mods:
        return {"state": "error", "versions": {}, "sig": ""}
    e = dict(os.environ)
    e["WAVE1_NO_WAIVERS"] = "1"
    e.pop("GOPROXY", None)
    e["GOWORK"] = "off"
    e.setdefault("GOTOOLCHAIN", "auto")
    res = replay(h, fn, entry, runs=1, env=e, prepare=make_prepare(mods, query, found, runner, e))
    failed, text = res[0]
    if failed and (text.startswith("harness-error") or fz_scrub.classify(text)[0] == "harness-error"):
        return {"state": "error", "versions": found, "sig": ""}
    sig = ""
    if failed:
        full, _, _, _ = fz_scrub.signature(text, fn, h["module"], (h["test_file"],))
        sig = full[:12]
    return {"state": "fails" if failed else "clean", "versions": found, "sig": sig}


def verdict(pin_fails, latest_state):
    if latest_state == "error":
        return "latest-error"
    lf = latest_state == "fails"
    if pin_fails and lf:
        return "both"
    if pin_fails:
        return "pin-only"
    return "latest-only" if lf else "no-repro"


def proposal(v, versions):
    ver = ", ".join("%s %s" % kv for kv in sorted(versions.items())) or "latest"
    return {
        "pin-only": "propose: disposition not-reportable; note 'fixed upstream in %s'; next action: bump pin" % ver,
        "both": "report candidate: still fails on %s" % ver,
        "latest-only": "fails only on %s: check the harness and the pin before treating as a finding" % ver,
        "no-repro": "",
        "latest-error": "latest does not build with this harness: inconclusive",
    }[v]


def pin_fails(r):
    """True when the pinned replay reproduced the crasher (with or without waivers)."""
    return r["verdict"] == "known-waived" or (r["n"] > 0 and r["verdict"] not in ("unmapped", "pre-minimization-artifact"))


def annotate(repo, results, head=False, harness_dir=None, latest=latest_replay, find=fz_intake.find_harness):
    """Add r['latest'] (and r['head'] with head=True) to every mapped result."""
    for r in results:
        if r["verdict"] == "unmapped":
            continue
        e = r["entry"]
        mod_dir = harness_dir(repo, e["project"])
        h = find(e["fn"], repo, mod_dir) if mod_dir else None
        if not h:
            continue
        lr = latest(h, e["fn"], e, "latest")
        r["latest"] = lr
        r["latest_verdict"] = verdict(pin_fails(r), lr["state"])
        if head:
            r["head"] = latest(h, e["fn"], e, "default-branch")


def print_latest(results):
    counts = {v: 0 for v in LATEST_VERDICTS}
    print("latest-replay (network; waivers off; one run per crasher):")
    for r in results:
        if "latest" not in r:
            continue
        v = r["latest_verdict"]
        counts[v] += 1
        vs = ", ".join("%s %s" % kv for kv in sorted(r["latest"]["versions"].items())) or "-"
        print("%-12s %-14s %-28s latest: %s" % (v, r["entry"]["project"], r["entry"]["fn"], vs))
        if "head" in r:
            hv = ", ".join("%s %s" % kv for kv in sorted(r["head"]["versions"].items())) or "-"
            print("    default branch: %s (%s)" % (r["head"]["state"], hv))
        p = proposal(v, r["latest"]["versions"])
        if p:
            print("    " + p)
    print("latest summary: " + " | ".join("%s %d" % kv for kv in counts.items()))
