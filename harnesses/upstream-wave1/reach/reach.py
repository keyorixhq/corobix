#!/usr/bin/env python3
"""reach.py: compute and cache which fuzz targets are reachable from untrusted input.

  reach.py run   [--keyorix DIR] [--dashdiag DIR] [--out registry/index/reachability.json]
  reach.py check [--index registry/index/reachability.json]   # cross-check with registry fields

Method and declared limits: see PREREG.md. Generated file only; never edits registry records.
Needs the Go toolchain and network/module cache for golang.org/x/tools (see go.mod here).
"""
import argparse, json, os, re, subprocess, sys, tempfile, time, glob

HERE = os.path.dirname(os.path.abspath(__file__))
WAVE = os.path.dirname(HERE)                       # harnesses/upstream-wave1
REPO = os.path.dirname(os.path.dirname(WAVE))      # fuzz-corpus root
RUNWAVE = os.path.join(WAVE, "run-wave.sh")
WEIGHTS = {"network-reachable": 4.0, "file/cli-reachable": 2.0, "linked-not-reachable": 1.0, "not-linked": 0.25}
NOISE = {"Close", "Error", "String", "Unwrap", "Reset", "Stop", "Shutdown", "Release", "Done"}
EXCLUDE_REQ = re.compile(r"^(fuzzcorpus/|github\.com/stretchr/testify|golang\.org/x/)")

CONSUMERS = {
    "keyorix":  {"pkgs": ["./server", "./cli", "./cmd/keyorix-mcp", "./cmd/keyorix-k8s-sync"]},
    "dashdiag": {"pkgs": ["./cmd/dsd"]},
}


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


def targets_and_primary():
    src = open(RUNWAVE).read()
    block = re.search(r"TARGETS=\((.*?)\n\)", src, re.S).group(1)
    targets = re.findall(r'"([^"]+:[^"]+)"', block)
    prim = {}
    pm = re.search(r"primary_mods\(\) \{(.*?)\n\}", src, re.S).group(1)
    for m in re.finditer(r'^\s*([\w./-]+)\)\s+echo "([^"]*)"', pm, re.M):
        prim[m.group(1)] = m.group(2).split()
    return targets, prim


def harness_dir(mod):
    return os.path.normpath(os.path.join(WAVE, mod))


def direct_requires(d):
    mods = []
    gm = open(os.path.join(d, "go.mod")).read()
    for blk in re.findall(r"require \((.*?)\)", gm, re.S) + re.findall(r"^require ([^\n(]+)$", gm, re.M):
        for line in blk.strip().splitlines():
            line = line.strip()
            if not line or "// indirect" in line or line.startswith("//"):
                continue
            p = line.split()[0]
            if not EXCLUDE_REQ.match(p):
                mods.append(p)
    return mods


def module_path(d):
    return re.search(r"^module (\S+)", open(os.path.join(d, "go.mod")).read(), re.M).group(1)


def main_run(a):
    t0 = time.time()
    targets, prim = targets_and_primary()
    env = dict(os.environ, GOWORK="off")
    binp = os.path.join(tempfile.gettempdir(), "reachbin")
    sh(["go", "build", "-o", binp, "."], cwd=HERE, env=env)

    # 1. harness symbols
    per_target = {}
    cache = {}
    all_syms, all_mods = set(), set()
    for t in targets:
        mod, fn = t.split(":", 1)
        d = harness_dir(mod)
        mods = sorted(set(prim.get(mod, [])) | set(direct_requires(d)))
        key = (d, tuple(mods))
        if key not in cache:
            cache[key] = json.loads(sh([binp, "harness", "-dir", d, "-mods", ",".join(mods)], env=env))
        syms = cache[key].get(fn, [])
        per_target[t] = {"mods": mods, "symbols": syms}
        all_syms.update(syms)
        all_mods.update(mods)
    print(f"harness symbols: {len(all_syms)} over {len(targets)} targets ({time.time()-t0:.0f}s)", file=sys.stderr)

    # 2. consumer graphs
    symf = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(sorted(all_syms), symf); symf.close()
    consumers = {}
    for name, cfg in CONSUMERS.items():
        d = os.path.expanduser(getattr(a, name))
        sha = sh(["git", "rev-parse", "--short=9", "HEAD"], cwd=d).strip()
        pref = module_path(d)
        s0 = time.time()
        p = subprocess.run(["/usr/bin/time", "-l", binp, "graph", "-dir", d, "-pkgs", ",".join(cfg["pkgs"]),
                            "-mods", ",".join(sorted(all_mods)), "-syms", symf.name, "-prefix", pref],
                           capture_output=True, text=True, env=env)
        if p.returncode != 0:
            sys.exit(f"graph failed for {name}: {p.stderr[-800:]}")
        rss = re.search(r"(\d+)\s+maximum resident set size", p.stderr)
        g = json.loads(p.stdout)
        consumers[name] = {"sha": sha, "module": pref, "entry_pkgs": cfg["pkgs"], "seconds": round(time.time() - s0),
                           "max_rss_mb": round(int(rss.group(1)) / 1048576) if rss else None, "roots": g["roots"], "_g": g}
        print(f"{name}: {consumers[name]['seconds']}s rss {consumers[name]['max_rss_mb']} MB roots {g['roots']}", file=sys.stderr)

    # 3. classify
    out = {"generated_by": "harnesses/upstream-wave1/reach/reach.py", "weights": WEIGHTS,
           "consumers": {}, "targets": {}}
    for name, c in consumers.items():
        out["consumers"][name] = {k: v for k, v in c.items() if k != "_g"}
    for t, info in per_target.items():
        rec = {"mods": info["mods"], "n_symbols": len(info["symbols"]), "symbols": info["symbols"]}
        best_w = 0.0
        for name, c in consumers.items():
            g = c["_g"]
            def classify(syms, refine):
                reached = [(g["symbols"][x], x) for x in syms if g["symbols"].get(x, {}).get("class", "").endswith("reachable")]
                if refine:  # drop trivial methods and paths through reflect (RTA conflates both)
                    reached = [(r, x) for r, x in reached if x.rsplit(".", 1)[-1] not in NOISE
                               and not any("reflect." in fr for fr in r.get("path", []))]
                net = sorted([r for r in reached if r[0]["class"] == "network-reachable"], key=lambda r: r[0]["path_len"])
                cli = sorted([r for r in reached if r[0]["class"] == "file/cli-reachable"], key=lambda r: r[0]["path_len"])
                linked = any(g["modules"].get(m, {}).get("linked") for m in info["mods"])
                mod_reached = any(g["modules"].get(m, {}).get("any_reached") for m in info["mods"])
                if net or cli:
                    r, x = (net or cli)[0]
                    return {"class": r["class"], "via_symbol": x, "root": r["root"], "path_len": r["path_len"], "path": r["path"]}
                if linked:
                    return {"class": "linked-not-reachable", "module_other_funcs_reached": mod_reached}
                return {"class": "not-linked"}
            e = classify(info["symbols"], False)
            e["refined"] = classify(info["symbols"], True)
            rec[name] = e
            best_w = max(best_w, WEIGHTS[e["refined"]["class"]])
        rec["weight"] = best_w
        out["targets"][t] = rec
    dest = os.path.abspath(a.out)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    json.dump(out, open(dest, "w"), indent=1, sort_keys=True); open(dest, "a").write("\n")
    print(f"wrote {dest} in {time.time()-t0:.0f}s", file=sys.stderr)


def parse_hand(v):
    """Hand-written registry reachability text -> True (reachable) / False / None (cannot tell)."""
    if not isinstance(v, str):
        return None
    s = v.strip().lower()
    if s.startswith("no") or "not reachable" in s or "tests only" in s or "absent" in s or s.startswith("not "):
        return False
    if s.startswith("yes") or s.startswith("reachable") or "network" in s:
        return True
    if "indirect" in s or s.startswith("linked"):
        return None
    return None


def main_check(a):
    idx = json.load(open(a.index))

    def sym_mods(t):
        out = set()
        for x in idx["targets"][t].get("symbols", []):
            out.add(x[2:] if x.startswith("(*") else x[1:] if x.startswith("(") else x)
        return out

    def targets_for(mod, by_symbols):
        res = []
        for t, v in idx["targets"].items():
            if by_symbols:
                hit = any(sm.startswith(mod + ".") or sm.startswith(mod + "/") for sm in sym_mods(t))
            else:
                hit = any(mod == m or mod.startswith(m + "/") or m.startswith(mod + "/") for m in v["mods"])
            if hit:
                res.append(t)
        return res

    tallies = {"A: harness-mods mapping, class as pre-registered": [0, 0],
               "B: symbol mapping, class as pre-registered": [0, 0],
               "C: symbol mapping, refined class": [0, 0]}
    rows = []
    for f in sorted(glob.glob(os.path.join(REPO, "registry", "findings", "*.json"))):
        r = json.load(open(f))
        reach = r.get("reachability") or {}
        mod = r.get("module", "")
        for cons in ("keyorix", "dashdiag"):
            hand = parse_hand(reach.get(cons))
            if hand is None:
                continue
            res = {}
            for key, by_sym, refined in (("A: harness-mods mapping, class as pre-registered", False, False),
                                         ("B: symbol mapping, class as pre-registered", True, False),
                                         ("C: symbol mapping, refined class", True, True)):
                tm = targets_for(mod, by_sym)
                if not tm:
                    continue
                cls = {idx["targets"][t][cons]["refined"]["class"] if refined else idx["targets"][t][cons]["class"] for t in tm}
                comp = bool(cls & {"network-reachable", "file/cli-reachable"})
                tallies[key][1] += 1
                tallies[key][0] += (comp == hand)
                res[key] = (comp, ",".join(sorted(cls)))
            if "C: symbol mapping, refined class" in res:
                comp, cl = res["C: symbol mapping, refined class"]
                rows.append((r["id"], cons, str(reach.get(cons))[:44], "reachable" if hand else "not",
                             "reachable" if comp else "not", cl, "ok" if comp == hand else "DISAGREE"))
    print("| record | consumer | hand-written | hand | computed (C) | computed class(es) | |")
    print("|---|---|---|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(r) + " |")
    print()
    for k, (ok, n) in tallies.items():
        print(f"agreement {k}: {ok}/{n}" + (f" = {100*ok/n:.0f}%" if n else ""))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--keyorix", default="~/proj/wt-reach-keyorix")
    r.add_argument("--dashdiag", default="~/proj/wt-reach-dashdiag")
    r.add_argument("--out", default=os.path.join(REPO, "registry", "index", "reachability.json"))
    c = sub.add_parser("check")
    c.add_argument("--index", default=os.path.join(REPO, "registry", "index", "reachability.json"))
    a = ap.parse_args()
    {"run": main_run, "check": main_check}[a.cmd](a)


if __name__ == "__main__":
    main()
