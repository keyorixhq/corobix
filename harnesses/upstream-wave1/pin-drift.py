#!/usr/bin/env python3
"""pin-drift.py: how far behind upstream are the libraries the wave-1 harnesses fuzz?

    pin-drift.py [--out FILE] [--no-github] [--only REGEX]

For every third-party library a harness requires directly (go.mod `require`
entries that are not `// indirect`, not fuzzcorpus/*), print one markdown row:
module, pinned version, consumers (keyorix/dashdiag: which pins/*.tsv list that
exact version), latest released version, newer?, commits on the default branch
since the pin, open registry records for the module, and a status:

  bump candidate      a newer released version exists
  fix pending release no newer release, the default branch is ahead, and a
                      registry record for the module says it is fixed on the
                      default branch / unreleased (e.g. KFZ-2026-041)
  no consumer         no consumer (keyorix/dashdiag) lists the module at all, so
                      there is no consumer bump to make; bump the harness by hand
  tooling             required only by harness dirs marked NOPINS (tool modules,
                      not a library under test)
  current             otherwise

Read-only: `go list -m -json` (module proxy), `gh api` GET calls, local files.
No network writes. Rows that cannot be resolved show `?` and never fail the run.
"""
import argparse, glob, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))


def sh(args, cwd=None):
    try:
        r = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=90)
    except Exception:
        return None
    return r.stdout if r.returncode == 0 else None


def harness_libs():
    """module -> {'pin': version, 'harnesses': [dirs]}"""
    libs = {}
    gomods = glob.glob(os.path.join(HERE, "*", "go.mod"))
    for gm in sorted(gomods):
        d = os.path.basename(os.path.dirname(gm))
        text = open(gm).read()
        for blk in re.findall(r"require\s*\((.*?)\)", text, re.S) + re.findall(r"^require\s+(\S+\s+\S+.*)$", text, re.M):
            for line in blk.splitlines():
                line = line.strip()
                if not line or line.startswith("//") or "// indirect" in line:
                    continue
                m = re.match(r"(\S+)\s+(v\S+)", line)
                if not m or m.group(1).startswith("fuzzcorpus/"):
                    continue
                e = libs.setdefault(m.group(1), {"pin": m.group(2), "harnesses": []})
                e["harnesses"].append(d)
                if e["pin"] != m.group(2):
                    e["pin"] += "|" + m.group(2)
    return libs


def consumers(mod, pin):
    out = []
    used = set()
    for pf in glob.glob(os.path.join(HERE, "*", "PINS")):
        used.update(open(pf).read().split())
    for tsv in sorted(glob.glob(os.path.join(HERE, "pins", "*.tsv"))):
        if os.path.basename(tsv) not in used:
            continue
        name = os.path.basename(tsv).split("-")[0]
        for line in open(tsv):
            f = line.rstrip("\n").split("\t")
            if len(f) >= 2 and f[0] == mod:
                out.append(name if f[1] == pin else f"{name}@{f[1]}")
    return sorted(set(out)) or ["-"]


def go_info(mod, ver):
    with tempfile.TemporaryDirectory() as t:
        o = sh(["go", "list", "-m", "-json", f"{mod}@{ver}"], cwd=t)
    if not o:
        return None
    try:
        return json.loads(o)
    except ValueError:
        return None


def repo_of(mod):
    m = re.match(r"github\.com/([^/]+)/([^/]+)", mod)
    return (m.group(1), m.group(2)) if m else None


def gh(path):
    o = sh(["gh", "api", path])
    try:
        return json.loads(o) if o else None
    except ValueError:
        return None


def base_ref(pin):
    m = re.search(r"-([0-9a-f]{12})$", pin)
    return m.group(1) if m else pin.split("+")[0]


def registry():
    recs = []
    for p in sorted(glob.glob(os.path.join(REPO, "registry", "findings", "*.json"))):
        try:
            recs.append(json.load(open(p)))
        except ValueError:
            pass
    return recs


FIX_RE = re.compile(r"fixed on (the )?default branch|unreleased|fixed in v?\d", re.I)
DEFAULT_RE = re.compile(r"fixed on (the )?default branch|unreleased", re.I)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--no-github", action="store_true")
    ap.add_argument("--only")
    a = ap.parse_args()
    recs = registry()
    rows = []
    for mod, e in sorted(harness_libs().items()):
        if a.only and not re.search(a.only, mod):
            continue
        pin = e["pin"].split("|")[0]
        cur = go_info(mod, pin)
        lat = go_info(mod, "latest")
        latest = lat["Version"] if lat else "?"
        newer = "?"
        if cur and lat and cur.get("Time") and lat.get("Time"):
            newer = "yes" if lat["Time"] > cur["Time"] else "no"
        ahead = "?"
        rp = repo_of(mod)
        if rp and not a.no_github:
            meta = gh(f"repos/{rp[0]}/{rp[1]}")
            if meta:
                cmp = gh(f"repos/{rp[0]}/{rp[1]}/compare/{base_ref(pin)}...{meta['default_branch']}")
                if cmp and "ahead_by" in cmp:
                    ahead = str(cmp["ahead_by"])
        mine = [r for r in recs if r.get("module") and (mod == r["module"] or mod.startswith(r["module"] + "/") or r["module"].startswith(mod + "/"))]
        active = [r["id"] for r in mine if r.get("disposition") == "active"]
        fixed_notes = [r["id"] for r in mine if FIX_RE.search((r.get("notes") or "") + " " + (r.get("versions") or ""))]
        pending = [r["id"] for r in mine if DEFAULT_RE.search((r.get("notes") or "") + " " + (r.get("versions") or ""))]
        cons = consumers(mod, pin)
        if all((os.path.isfile(os.path.join(HERE, h, "NOPINS")) for h in e["harnesses"])):
            status = "tooling"
        elif cons == ["-"]:
            status = "no consumer"
        elif newer == "yes":
            status = "bump candidate"
        elif ahead not in ("?", "0") and pending:
            status = "fix pending release"
        else:
            status = "current" if newer in ("no",) else "unknown"
        rows.append((mod, pin, ",".join(cons), latest, newer, ahead,
                     ",".join(active) or "-", ",".join(fixed_notes) or "-", status))
    hdr = ["module", "pin", "consumers", "latest", "newer", "default-branch commits ahead", "active KFZ", "KFZ mentioning a fix", "status"]
    out = ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    s = "\n".join(out) + "\n"
    print(s)
    if a.out:
        open(a.out, "w").write(s)


if __name__ == "__main__":
    sys.exit(main())
