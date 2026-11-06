#!/usr/bin/env python3
"""Version-differential replay and fuzz-the-diff for the wave-1 harnesses.

  vdiff.py [--private DIR] [--only yaml,pkcs8] [--extra DIR ...] CMD

  corpus [--grow SECS]   build the corpus list (fuzz cache + saved crashers)
  replay                 build pin and latest, replay the corpus on both,
                         classify the differences
  funcs                  list functions that differ between pin and latest
  focus [--sample N]     which changed functions the corpus reaches; writes
                         focus-funcs.txt and a focus seed set
  all                    corpus, replay, funcs, focus

Privacy (same rule as run-wave.sh): fuzz inputs live only under
<private>/vdiff/; stdout carries counts, result words and library function
names, never input bytes or log lines. <private> must not be inside the
fuzz-corpus checkout.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
WAVE = HERE.parent
REPO = WAVE.parent.parent

# fuzz functions each probe understands
FUNCS = {
    "yaml": ["FuzzYAMLv3FamilyDifferential"],
    "jsonschema": ["FuzzJSONSchemaV6CompileValidate", "FuzzGoogleJSONSchemaResolveValidate"],
    "uritemplate": ["FuzzURITemplate"],
    "pkcs8": ["FuzzPKCS8"],
}
BAD = ("panic", "timeout", "fatal")


def die(msg):
    print("vdiff.py: " + msg, file=sys.stderr)
    sys.exit(2)


def run(cmd, cwd=None, env=None, timeout=None, check=False):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run(cmd, cwd=cwd, env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=timeout)
    out = p.stdout.decode("utf-8", "replace")
    if check and p.returncode != 0:
        raise RuntimeError("%s failed (rc=%d)" % (cmd[0], p.returncode))
    return p.returncode, out


GOENV = {"GOWORK": "off", "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": os.environ.get("GOTOOLCHAIN", "local")}


def wave_fn(expr):
    """Evaluate a function from run-wave.sh (primary_mods / resolve_version)."""
    _, out = run(["bash", "-c", "RUN_WAVE_SOURCE_ONLY=1 source ./run-wave.sh; " + expr], cwd=str(WAVE))
    return out.strip()


def primary_mods(h):
    return wave_fn("primary_mods %s" % h).split()


def resolve(h, mod, kind):
    return wave_fn("resolve_version '%s' '%s' %s" % (WAVE / h, mod, kind))


def pkgname(h):
    for f in sorted((WAVE / h).glob("*_test.go")):
        m = re.search(r"^package (\w+)", f.read_text(), re.M)
        if m:
            return m.group(1)
    die("no package clause in " + h)


def modpath(h):
    return re.search(r"^module (\S+)", (WAVE / h / "go.mod").read_text(), re.M).group(1)


def orig_pin(dirp, mod):
    """Version of mod in the harness go.mod as committed (before any go get)."""
    m = re.search(r"^\s*(?:require\s+)?%s\s+(\S+)" % re.escape(mod), (Path(dirp) / "go.mod.orig").read_text(), re.M)
    return m.group(1) if m else ""


class Build:
    """A throw-away copy of a harness at the pin or at the latest module versions."""

    def __init__(self, h, target, keep=False):
        self.h, self.target = h, target
        self.tmp = Path(tempfile.mkdtemp(prefix="vdiff.%s.%s." % (h, re.sub(r"[^A-Za-z0-9]", "_", target)[:20])))
        self.dir = self.tmp / "h"
        self.versions = {}
        self.error = None
        src = WAVE / h
        shutil.copytree(src, self.dir, ignore=shutil.ignore_patterns("testdata"))
        shutil.copy(str(src / "go.mod"), str(self.dir / "go.mod.orig"))
        for m in re.finditer(r"^replace (\S+) => (\.\.?/\S+)", (src / "go.mod").read_text(), re.M):
            absd = (src / m.group(2)).resolve()
            run(["go", "mod", "edit", "-replace", "%s=%s" % (m.group(1), absd)], cwd=str(self.dir), env=GOENV)
        forced = {}
        if target.startswith("ver:"):   # control runs: "ver:mod=version,mod2=version"
            forced = dict(x.split("=", 1) for x in target[4:].split(","))
        patched = {}
        if target.startswith("patch:"):   # planted-defect control: "patch:mod=/path/to/modified/copy"
            patched = dict(x.split("=", 1) for x in target[6:].split(","))
        for mod in primary_mods(h):
            if patched:
                if mod in patched:
                    run(["go", "mod", "edit", "-replace", "%s=%s" % (mod, patched[mod])], cwd=str(self.dir), env=GOENV)
            elif forced:
                if mod in forced:
                    rc, _ = run(["go", "get", "%s@%s" % (mod, forced[mod])], cwd=str(self.dir), env=GOENV)
                    if rc != 0:
                        self.error = "go get %s@%s failed" % (mod, forced[mod])
                        return
            elif target != "pin":
                v = resolve(h, mod, target)
                if not v and target == "head":
                    v = ""   # no resolvable default branch: this module stays at the pin
                elif not v:
                    self.error = "could not resolve %s@%s" % (mod, target)
                    return
                if v and target == "head":
                    # a stale default branch can be older than the pin: never downgrade
                    tf = ["go", "list", "-m", "-f", "{{.Time}}"]
                    _, pt = run(tf + ["%s@%s" % (mod, orig_pin(self.dir, mod))], cwd=str(self.dir), env=GOENV)
                    _, ht = run(tf + ["%s@%s" % (mod, v)], cwd=str(self.dir), env=GOENV)
                    if pt.strip() and ht.strip() and ht.strip() <= pt.strip():
                        v = ""
                if v:
                    rc, _ = run(["go", "get", "%s@%s" % (mod, v)], cwd=str(self.dir), env=GOENV)
                    if rc != 0:
                        self.error = "go get %s@%s failed" % (mod, v)
                        return
            rc, out = run(["go", "list", "-m", "-f", "{{.Version}}", mod], cwd=str(self.dir), env=GOENV)
            self.versions[mod] = "patched" if mod in patched else (out.strip() if rc == 0 else "?")
        pkg = pkgname(h)
        for tmpl, name in ((HERE / "corpus_test.go.tmpl", "zz_vdiff_replay_test.go"),
                           (HERE / "probes" / h / "vdiff_probe_test.go.tmpl", "zz_vdiff_probe_test.go")):
            (self.dir / name).write_text(tmpl.read_text().replace("PKGNAME", pkg))

    def compile(self, cover_pkgs=None):
        out = str(self.tmp / ("cov.test" if cover_pkgs else "vd.test"))
        cmd = ["go", "test", "-c", "-o", out]
        if cover_pkgs:
            cmd += ["-cover", "-coverpkg=" + ",".join(cover_pkgs)]
        rc, _ = run(cmd + ["."], cwd=str(self.dir), env=GOENV)
        if rc != 0:
            self.error = "build failed"
            return None
        return out

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def vroot(private, h):
    d = Path(private) / "vdiff" / h
    d.mkdir(parents=True, exist_ok=True)
    return d


def read_digest(path):
    d = {}
    if Path(path).exists():
        for line in Path(path).read_text().splitlines():
            f = line.split("\t")
            if len(f) == 4:
                d[(f[0], f[1])] = (f[2], f[3])
    return d


def replay_binary(binary, rundir, listfile, out, timeout=1800):
    """Run the replay binary; resume after a fatal crash, recording the input in flight."""
    env = {"VDIFF_OUT": str(out), "VDIFF_LIST": str(listfile)}
    fatals = 0
    for _ in range(40):
        try:
            rc, _o = run([binary, "-test.run", "^TestVDiffReplay$", "-test.timeout", "25m"],
                         cwd=str(rundir), env=env, timeout=timeout)
        except subprocess.TimeoutExpired:
            rc = 124
        cur = Path(str(out) + ".cur")
        if rc == 0 and not cur.exists():
            return fatals, True
        if cur.exists():
            idfn = cur.read_text().strip().split("\t")
            cur.unlink()
            if len(idfn) == 2:
                with open(out, "a") as fh:
                    fh.write("%s\t%s\tfatal\t-\n" % (idfn[0], idfn[1]))
                fatals += 1
                continue
        return fatals, rc == 0
    return fatals, False


def comps(word):
    if "=" not in word:
        return {"": word}
    return dict(c.split("=", 1) for c in word.split(","))


def classify(p, l):
    """p, l = (word, hash). Returns (class, detail) or None when equal."""
    if p == l:
        return None
    pc, lc = comps(p[0]), comps(l[0])
    reg, fix, chg = [], [], []
    for k in sorted(set(pc) | set(lc)):
        a, b = pc.get(k, "missing"), lc.get(k, "missing")
        if a == b:
            continue
        if a in BAD and b not in BAD:
            fix.append("%s:%s->%s" % (k, a, b))
        elif b in BAD and a not in BAD:
            reg.append("%s:%s->%s" % (k, a, b))
        else:
            chg.append("%s:%s->%s" % (k, a, b))
    if reg:
        return "regression-in-latest", ";".join(reg + fix + chg)
    if fix:
        return "fixed-in-latest", ";".join(fix + chg)
    if chg:
        return "behaviour-change", ";".join(chg)
    return "behaviour-change", "same verdicts, different output"


# ---------------------------------------------------------------- corpus

def go_cache():
    return Path(run(["go", "env", "GOCACHE"])[1].strip())


def cmd_corpus(a, h):
    vr = vroot(a.private, h)
    cdir = vr / "corpus"
    if cdir.exists():
        shutil.rmtree(cdir)
    n_cache = n_crash = grown = 0
    if a.grow:
        b = Build(h, "pin")
        try:
            for fn in FUNCS[h]:
                before = len(list((go_cache() / "fuzz" / modpath(h) / fn).glob("*"))) if (go_cache() / "fuzz" / modpath(h) / fn).exists() else 0
                run(["go", "test", "-run", "^$", "-fuzz", "^%s$" % fn, "-fuzztime", "%ds" % a.grow,
                     "-parallel", "2", "."], cwd=str(b.dir), env=GOENV, timeout=a.grow + 600)
                seeds = b.dir / "testdata" / "fuzz" / fn
                if seeds.exists() and any(seeds.iterdir()):
                    gc = vr / "grow-crashers" / fn
                    gc.mkdir(parents=True, exist_ok=True)
                    for f in seeds.iterdir():
                        shutil.move(str(f), str(gc / f.name))
                        grown += 1
        finally:
            b.close()
    for fn in FUNCS[h]:
        dst = cdir / fn
        dst.mkdir(parents=True, exist_ok=True)
        src = go_cache() / "fuzz" / modpath(h) / fn
        if src.exists():
            for f in sorted(src.iterdir()):
                if not f.name.startswith("."):
                    shutil.copy(str(f), str(dst / f.name))
                    n_cache += 1
        for f in sorted((HERE / "seeds" / h / fn).glob("*")):   # hand-written seeds the fuzz cache never keeps
            shutil.copy(str(f), str(dst / ("seed-" + f.name)))
        roots = [Path(a.private)] + [Path(x) for x in (a.extra or [])]
        for r in roots:
            for f in (r / "crashers" / h / fn).glob("*/*"):
                if f.is_file():
                    shutil.copy(str(f), str(dst / ("crasher-" + f.parent.name + "-" + f.name)))
                    n_crash += 1
    lines = []
    for fn in FUNCS[h]:
        for f in sorted((cdir / fn).iterdir()):
            lines.append("%s\t%s" % (fn, f))
    (vr / "corpus.list").write_text("\n".join(lines) + ("\n" if lines else ""))
    print("%-12s corpus: %d inputs (cache %d, saved crashers %d), grow-crashers %d" % (h, len(lines), n_cache, n_crash, grown))


# ---------------------------------------------------------------- replay

def cmd_replay(a, h):
    vr = vroot(a.private, h)
    lst = vr / "corpus.list"
    if not lst.exists() or not lst.read_text().strip():
        print("%-12s replay: no corpus (run corpus first)" % h)
        return
    res = {}
    builds = {}
    try:
        for tgt in ("pin", "latest"):
            b = Build(h, a.against if tgt == "latest" else tgt)
            builds[tgt] = b
            if b.error:
                print("%-12s replay: %s %s" % (h, tgt, b.error))
                return
            binary = b.compile()
            if not binary:
                print("%-12s replay: %s %s" % (h, tgt, b.error))
                return
            out = vr / ("digest-%s.tsv" % tgt)
            out.unlink(missing_ok=True)
            fatals, ok = replay_binary(binary, b.dir, lst, out)
            res[tgt] = (read_digest(out), fatals, ok, binary)
        pin, lat = res["pin"][0], res["latest"][0]
        vers = {m: (builds["pin"].versions.get(m), builds["latest"].versions.get(m)) for m in builds["pin"].versions}
        moved = [m for m, (x, y) in vers.items() if x != y]
        diffs = []
        for k in sorted(set(pin) | set(lat)):
            c = classify(pin.get(k, ("missing", "-")), lat.get(k, ("missing", "-")))
            if c:
                diffs.append((k, c))
        # re-run the differing inputs on both builds: a difference must repeat
        stable = []
        if diffs:
            sub = vr / "recheck.list"
            files = {}
            for line in lst.read_text().splitlines():
                fn, p = line.split("\t", 1)
                sid = hashlib.sha256(Path(p).read_bytes()).hexdigest()[:12]
                files[(sid, fn)] = p
            sub.write_text("".join("%s\t%s\n" % (k[1], files[k]) for k, _ in diffs if k in files))
            rc = {}
            for tgt in ("pin", "latest"):
                o = vr / ("recheck-%s.tsv" % tgt)
                o.unlink(missing_ok=True)
                replay_binary(res[tgt][3], builds[tgt].dir, sub, o)
                rc[tgt] = read_digest(o)
            for k, (cls, det) in diffs:
                same = rc["pin"].get(k) == pin.get(k) and rc["latest"].get(k) == lat.get(k)
                stable.append((k, cls if same else "unstable", det))
            rep = vr / "report.tsv"
            ddir = vr / "diffs"
            if ddir.exists():
                shutil.rmtree(ddir)
            with open(rep, "w") as fh:
                for (sid, fn), cls, det in stable:
                    p = files.get((sid, fn))
                    fh.write("%s\t%s\t%s\t%s\t%s\t%s\n" % (sid, fn, cls, det,
                                                       pin.get((sid, fn), ("missing",))[0], lat.get((sid, fn), ("missing",))[0]))
                    if p:
                        (ddir / cls).mkdir(parents=True, exist_ok=True)
                        shutil.copy(p, str(ddir / cls / (sid + ".txt")))
        cnt = collections.Counter(c for _, c, _ in stable)
        print("%-12s replay: %d inputs, pin vs %s, moved modules: %s" % (
            h, len(pin), a.against, ", ".join("%s %s->%s" % (m.split("/")[-1], vers[m][0], vers[m][1]) for m in moved) or "none (pin == latest)"))
        print("%-12s   fatal pin/latest: %d/%d | equal %d | %s" % (
            h, res["pin"][1], res["latest"][1], len(pin) - len(diffs),
            ", ".join("%s %d" % (k, v) for k, v in sorted(cnt.items())) or "no differences"))
        if stable:
            print("%-12s   differing inputs (private): %s" % (h, vr / "diffs"))
            det = collections.Counter(d for _, c, d in stable if c != "unstable")
            for d, n in det.most_common(6):
                print("%-12s     %3d x %s" % (h, n, d))
    finally:
        for b in builds.values():
            b.close()


# ---------------------------------------------------------------- funcs / focus

def module_dir(b, mod, ver):
    rc, out = run(["go", "mod", "download", "-json", "%s@%s" % (mod, ver)], cwd=str(b.dir), env=GOENV)
    if rc != 0:
        return None
    try:
        return json.loads(out)["Dir"]
    except Exception:
        return None


def fdiff_binary():
    out = Path(tempfile.gettempdir()) / "vdiff-fdiff"
    rc, _ = run(["go", "build", "-o", str(out), "."], cwd=str(HERE / "fdiff"))
    if rc != 0:
        die("could not build fdiff")
    return str(out)


def changed_funcs(a, h):
    """-> {mod: (oldver, newver, [rows])} for modules whose versions differ."""
    vr = vroot(a.private, h)
    fd = fdiff_binary()
    pin = Build(h, "pin")
    res = {}
    try:
        for mod in primary_mods(h):
            if a.against.startswith("patch:"):
                res[mod] = (pin.versions.get(mod), "patched", [])
                continue
            if a.against.startswith("ver:"):
                newv = dict(x.split("=", 1) for x in a.against[4:].split(",")).get(mod)
                if newv is None:
                    res[mod] = (pin.versions.get(mod), pin.versions.get(mod), [])
                    continue
            else:
                newv = resolve(h, mod, a.against)
            oldv = pin.versions.get(mod)
            if not newv or newv == oldv:
                res[mod] = (oldv, newv, [])
                continue
            if a.against == "head":
                tf = ["go", "list", "-m", "-f", "{{.Time}}"]
                _, pt = run(tf + ["%s@%s" % (mod, oldv)], cwd=str(pin.dir), env=GOENV)
                _, ht = run(tf + ["%s@%s" % (mod, newv)], cwd=str(pin.dir), env=GOENV)
                if not ht.strip() or (pt.strip() and ht.strip() <= pt.strip()):
                    res[mod] = (oldv, oldv, [])   # default branch is not ahead of the pin
                    continue
            od, nd = module_dir(pin, mod, oldv), module_dir(pin, mod, newv)
            if not od or not nd:
                res[mod] = (oldv, newv, None)
                continue
            rc, out = run([fd, od, nd])
            rows = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
            res[mod] = (oldv, newv, rows)
            (vr / ("funcs-%s.jsonl" % mod.replace("/", "_"))).write_text("".join(json.dumps(r) + "\n" for r in rows))
    finally:
        pin.close()
    return res


def cmd_funcs(a, h):
    for mod, (o, n, rows) in changed_funcs(a, h).items():
        n = n or "(no newer %s)" % a.against
        if rows is None:
            print("%-12s funcs: %s %s -> %s: could not fetch both versions" % (h, mod, o, n))
        elif not rows and o == n:
            print("%-12s funcs: %s %s: pin is latest" % (h, mod, o))
        else:
            c = collections.Counter(r["kind"] for r in rows)
            print("%-12s funcs: %s %s -> %s: changed %d, added %d, removed %d" % (
                h, mod, o, n, c["changed"], c["added"], c["removed"]))


def parse_profile(path):
    blocks = []
    for line in Path(path).read_text().splitlines()[1:]:
        m = re.match(r"(.+):(\d+)\.\d+,(\d+)\.\d+ (\d+) (\d+)$", line)
        if m and int(m.group(5)) > 0:
            blocks.append((m.group(1), int(m.group(2)), int(m.group(3))))
    return blocks


def cmd_focus(a, h):
    vr = vroot(a.private, h)
    lst = vr / "corpus.list"
    if not lst.exists() or not lst.read_text().strip():
        print("%-12s focus: no corpus (run corpus first)" % h)
        return
    ch = changed_funcs(a, h)
    targets = []   # (mod, row) with an OLD position
    for mod, (o, n, rows) in ch.items():
        for r in rows or []:
            if r["kind"] in ("changed", "removed") and r.get("old"):
                targets.append((mod, r))
    if not targets:
        print("%-12s focus: no changed functions between pin and latest" % h)
        return
    b = Build(h, "pin")
    try:
        mods = [m for m in ch if ch[m][2]]
        binary = b.compile([m + "/..." for m in mods])
        if not binary:
            print("%-12s focus: %s" % (h, b.error))
            return
        entries = [l.split("\t", 1) for l in lst.read_text().splitlines()]
        bydir = collections.defaultdict(list)
        for fn, p in entries:
            bydir[fn].append(p)
        sample = []
        while len(sample) < a.sample and any(bydir.values()):
            for fn in list(bydir):
                if bydir[fn]:
                    sample.append((fn, bydir[fn].pop(0)))
                    if len(sample) >= a.sample:
                        break
        cover = collections.defaultdict(set)   # (mod, file, func) -> entry paths
        per_entry = {}
        tmp = Path(tempfile.mkdtemp(prefix="vdiff.cov."))
        try:
            for n, (fn, p) in enumerate(sample):
                one = tmp / "one.list"
                one.write_text("%s\t%s\n" % (fn, p))
                prof = tmp / "p.out"
                prof.unlink(missing_ok=True)
                run([binary, "-test.run", "^TestVDiffReplay$", "-test.coverprofile=" + str(prof)],
                    cwd=str(b.dir), env={"VDIFF_OUT": str(tmp / "o.tsv"), "VDIFF_LIST": str(one)}, timeout=120)
                (tmp / "o.tsv").unlink(missing_ok=True)
                if not prof.exists():
                    continue
                hit = set()
                for path, sl, el in parse_profile(prof):
                    for mod, r in targets:
                        if path == mod + "/" + r["file"] and r["old"]["start"] <= sl <= r["old"]["end"]:
                            hit.add((mod, r["file"], r["func"]))
                per_entry[(fn, p)] = hit
                for k in hit:
                    cover[k].add(p)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        fdir = vr / "focus"
        fdir.mkdir(exist_ok=True)
        reached = 0
        with open(fdir / "funcs.tsv", "w") as fh, open(fdir / "focus-funcs.txt", "w") as ff:
            for mod, r in sorted(targets, key=lambda t: (t[0], t[1]["file"], t[1]["func"])):
                k = (mod, r["file"], r["func"])
                n = len(cover.get(k, ()))
                reached += 1 if n else 0
                fh.write("%s\t%s\t%s\t%s\t%d\n" % (mod, r["file"], r["func"], r["kind"], n))
                ff.write("%s.%s\n" % (r["file"], r["func"]))
        seeds = fdir / "focus-seeds"
        if seeds.exists():
            shutil.rmtree(seeds)
        ranked = sorted(per_entry.items(), key=lambda kv: -len(kv[1]))
        kept = 0
        for (fn, p), hit in ranked:
            if not hit or kept >= 40:
                break
            (seeds / fn).mkdir(parents=True, exist_ok=True)
            shutil.copy(p, str(seeds / fn / Path(p).name))
            kept += 1
        print("%-12s focus: %d changed/removed funcs, %d reached by a %d-entry sample, %d unreached; %d focus seeds -> %s" % (
            h, len(targets), reached, len(per_entry), len(targets) - reached, kept, seeds))
    finally:
        b.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--private", default=os.environ.get("WAVE1_PRIVATE", str(Path.home() / "proj/fuzz-upstream-wave1/private")))
    ap.add_argument("--only", default=",".join(FUNCS))
    ap.add_argument("--extra", action="append", help="more private trees holding crashers/<harness>/<Func>/<ts>/")
    ap.add_argument("--against", default="latest",
                    help="latest | head | ver:<module>=<version>[,...] | patch:<module>=<dir> (control runs: forced version or a planted-defect copy)")
    ap.add_argument("--grow", type=int, default=0, help="corpus: seconds of pin-only fuzzing per func first")
    ap.add_argument("--sample", type=int, default=120, help="focus: corpus entries measured per harness")
    ap.add_argument("cmd", choices=["corpus", "replay", "funcs", "focus", "all"])
    a = ap.parse_args()
    priv = Path(a.private).resolve()
    if str(priv).startswith(str(REPO)):
        die("--private must not be inside the fuzz-corpus checkout")
    a.private = str(priv)
    for h in a.only.split(","):
        if h not in FUNCS:
            die("unknown harness " + h)
        steps = ["corpus", "replay", "funcs", "focus"] if a.cmd == "all" else [a.cmd]
        for s in steps:
            globals()["cmd_" + s](a, h)


if __name__ == "__main__":
    main()
