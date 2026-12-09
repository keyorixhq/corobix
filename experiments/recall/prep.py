#!/usr/bin/env python3
"""Fetch the vulnerable and fixed tree of each recall-benchmark target (no fuzzing).
Output: ~/proj/recall-bench/<ID>/{vuln,fixed}/ and manifest.json. Network: Go module proxy only."""
import json, os, re, shutil, subprocess, sys, tempfile

SRC = os.path.expanduser("~/proj/sagax-research/benchmark.json")
OUT = os.path.expanduser("~/proj/recall-bench")
ROOT = {  # module root where the benchmark names a sub-package
    "golang.org/x/crypto/ssh": "golang.org/x/crypto",
    "golang.org/x/net/html": "golang.org/x/net",
    "golang.org/x/image/tiff": "golang.org/x/image",
}
PKG = {  # package directory of the entry point, relative to the module root
    "B01": ".", "B02": ".", "B03": ".", "B04": "ssh", "B05": "encoding/protojson",
    "B06": "encoding/unicode", "B07": "language", "B08": "html", "B09": "tiff",
    "B10": ".", "B11": ".", "B12": ".", "B13": ".", "B14": ".", "B15": "parser",
    "B16": ".", "B17": "language/parser", "B18": "plumbing/format/index",
    "B19": ".", "B20": ".",
}

def vuln_query(v):
    if re.fullmatch(r"v\d+\.\d+\.\d+[\w.+-]*", v):
        return v
    m = re.search(r"\b([0-9a-f]{40})\b", v)
    return m.group(1) if m else None

def download(mod, ver, tmp):
    env = dict(os.environ, GOFLAGS="-mod=mod", GOTOOLCHAIN="local", GOWORK="off")
    r = subprocess.run(["go", "mod", "download", "-json", f"{mod}@{ver}"], cwd=tmp,
                       env=env, capture_output=True, text=True)
    try:
        j = json.loads(r.stdout)
    except Exception:
        return None, (r.stderr or r.stdout)[-300:]
    if j.get("Error"):
        return None, j["Error"][-300:]
    return j, None

def main():
    only = set(sys.argv[1:])
    items = json.load(open(SRC))
    os.makedirs(OUT, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="recallprep-")
    open(os.path.join(tmp, "go.mod"), "w").write("module recallprep\n\ngo 1.22\n")
    manifest = []
    for e in items:
        if only and e["id"] not in only:
            continue
        mod = ROOT.get(e["module"], e["module"])
        rec = {"id": e["id"], "module_root": mod, "pkg_dir": PKG[e["id"]],
               "entrypoint": e["entrypoint"], "class": e["class"]}
        vq = vuln_query(e["vulnerable_version"])
        fq = e["fixed_version"]
        rec["vuln_query"], rec["fixed_query"] = vq, fq
        for side, q in (("vuln", vq), ("fixed", fq)):
            if not q:
                rec[side] = {"error": "no version or commit parsed"}
                continue
            j, err = download(mod, q, tmp)
            if not j:
                rec[side] = {"error": err}
                continue
            dst = os.path.join(OUT, e["id"], side)
            shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(j["Dir"], dst, symlinks=True)
            for dp, dn, fn in os.walk(dst):
                os.chmod(dp, 0o755)
                for f in fn:
                    p = os.path.join(dp, f)
                    if not os.path.islink(p):
                        os.chmod(p, 0o644)
            rec[side] = {"version": j["Version"], "dir": dst,
                         "pkg_exists": os.path.isdir(os.path.join(dst, PKG[e["id"]]))}
        manifest.append(rec)
        print(e["id"], mod, rec["vuln"].get("version", rec["vuln"].get("error", "?"))[:40], "->",
              rec["fixed"].get("version", rec["fixed"].get("error", "?"))[:40], flush=True)
    path = os.path.join(OUT, "manifest.json")
    old = {}
    if only and os.path.exists(path):
        old = {r["id"]: r for r in json.load(open(path))}
    old.update({r["id"]: r for r in manifest})
    json.dump(sorted(old.values(), key=lambda r: r["id"]), open(path, "w"), indent=1)
    shutil.rmtree(tmp, ignore_errors=True)
    print("DONE", len(manifest), flush=True)

main()
