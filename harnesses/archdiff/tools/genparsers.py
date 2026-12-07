#!/usr/bin/env python3
"""Generate an archdiff adapter for the string/[]byte parser functions of a Go package.

  genparsers.py PKGDIR GOOS GOARCH OUT_ADAPTER_DIR [--seeds-out DIR] [--name NAME]

Takes the files the package compiles for GOOS/GOARCH (go list), finds package-level
functions with ONE parameter of type string or []byte and at least one result, whose
name looks like a parser, and emits adapter.go registering ONE target "<name>-all"
that calls every parser on each input (a recover per parser, one digest label per
result). Also harvests long raw-string literals from the package's _test.go files as
seed inputs (what the maintainers believe command output looks like).
"""
import json, os, re, subprocess, sys

NAME = re.compile(r"^(?:parse|Parse|extract|Extract|decode|Decode|normali[sz]e|classify|sanitize|Sanitize|summari[sz]e|clean|trim|strip|unquote|detect|split|scan|read\w*From)[A-Za-z0-9_]*$")
FUNC = re.compile(r"^func ([A-Za-z0-9_]+)\((?:\w+ )?(string|\[\]byte)\)\s*(\([^)]*\)|[\w\[\]\*\.]+)\s*\{", re.M)
BACKTICK = re.compile(r"`([^`]{30,4000})`", re.S)


def split_results(r):
    r = r.strip()
    if r.startswith("("):
        r = r[1:-1]
    out, depth, cur = [], 0, ""
    for ch in r:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    # drop result names ("a int" -> "int")
    res = []
    for x in out:
        parts = x.split()
        res.append(parts[-1] if len(parts) > 1 and not x.startswith(("[]", "map[", "*", "func")) else x)
    return res


DENY = re.compile(r"\b(os|exec|ioutil|syscall|net|http|filepath|unix|runtime)\.|ReadFile|WriteFile|runCmd|RunCommand|Command\(|time\.Now|rand\.")


def body_of(src, start):
    """text of the function body starting at the '{' found from index start."""
    i = src.index("{", start)
    depth, j = 0, i
    while j < len(src):
        c = src[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return src[i:j + 1]
        j += 1
    return src[i:]


def main():
    pkgdir, goos, goarch, outdir = sys.argv[1:5]
    seeds_out = sys.argv[sys.argv.index("--seeds-out") + 1] if "--seeds-out" in sys.argv else None
    name = sys.argv[sys.argv.index("--name") + 1] if "--name" in sys.argv else os.path.basename(os.path.abspath(pkgdir))
    env = dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="0")
    info = json.loads(subprocess.run(["go", "list", "-json", "."], cwd=pkgdir, env=env, capture_output=True, text=True, check=True).stdout)
    files = info.get("GoFiles", [])
    funcs, skipped = [], []
    for f in files:
        src = open(os.path.join(pkgdir, f), errors="replace").read()
        for m in FUNC.finditer(src):
            fn, ptype, ret = m.group(1), m.group(2), m.group(3)
            if not NAME.match(fn) or "[" in fn:
                continue
            res = split_results(ret)
            if not res or res == ["{"]:
                continue
            if DENY.search(body_of(src, m.end() - 1)):
                skipped.append(fn)
                continue
            funcs.append((fn, ptype, res, f))
    if "--also" in sys.argv:
        og, oa = sys.argv[sys.argv.index("--also") + 1].split("/")
        env2 = dict(env, GOOS=og, GOARCH=oa)
        files2 = set(json.loads(subprocess.run(["go", "list", "-json", "."], cwd=pkgdir, env=env2, capture_output=True, text=True, check=True).stdout).get("GoFiles", []))
        funcs = [x for x in funcs if x[3] in files2]
    seen, uniq = set(), []
    for fn in funcs:
        if fn[0] not in seen:
            seen.add(fn[0])
            uniq.append(fn)
    os.makedirs(outdir, exist_ok=True)
    L = ["package adapter", "", 'import (', '\t"fmt"', '\t"testing"', ')', "",
         "func adxPanicTo(d *AdxD, label string) {", "\tif r := recover(); r != nil {",
         '\t\td.Str(label+".panic", AdxNorm(fmt.Sprint(r)))', "\t}", "}", "",
         "func init() {", '\tAdxRegister("%s-all", func(tb testing.TB) [][]byte { return nil }, func(in []byte, d *AdxD) {' % name,
         "\t\tif len(in) > 65536 {", '\t\t\td.Str("skip", "size")', "\t\t\treturn", "\t\t}", "\t\ts := string(in)", "\t\t_ = s"]
    L.append("\t\tonly := adxOnly()")
    for fn, ptype, res, f in uniq:
        arg = "s" if ptype == "string" else "in"
        vars_ = ["r%d" % i for i in range(len(res))]
        L.append("\t\tif only == \"\" || only == \"%s\" {" % fn)
        L.append("\t\t\tfunc() {")
        L.append("\t\t\t\tdefer adxPanicTo(d, \"%s\")" % fn)
        L.append("\t\t\t\t%s := %s(%s)" % (", ".join(vars_), fn, arg))
        for i, t in enumerate(res):
            if t == "error":
                L.append("\t\t\t\td.Err(\"%s.r%d\", r%d)" % (fn, i, i))
            else:
                L.append("\t\t\t\td.Any(\"%s.r%d\", r%d)" % (fn, i, i))
        L.append("\t\t\t}()")
        L.append("\t\t}")
    L.append("\t})")
    L.append("}")
    open(os.path.join(outdir, "adapter.go"), "w").write("\n".join(L) + "\n")
    open(os.path.join(outdir, "only.go"), "w").write('package adapter\n\nimport "os"\n\nfunc adxOnly() string { return os.Getenv("ADX_ONLY") }\n')
    spec = {"dir": os.path.relpath(os.path.abspath(pkgdir), os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))),
            "pkg": ".", "goos": goos, "src": {"*": ["__SEEDS__"]}}
    json.dump(spec, open(os.path.join(outdir, "target.json"), "w"), indent=1)
    print("parsers: %d (skipped %d with os/exec/net/time.Now/rand in the body) from %d files" % (len(uniq), len(skipped), len(files)))
    open(os.path.join(outdir, "SKIPPED.txt"), "w").write("\n".join(skipped) + "\n")
    if seeds_out:
        os.makedirs(seeds_out, exist_ok=True)
        n = 0
        seenlit = set()
        for f in sorted(os.listdir(pkgdir)):
            if f.endswith("_test.go"):
                for m in BACKTICK.finditer(open(os.path.join(pkgdir, f), errors="replace").read()):
                    lit = m.group(1)
                    if lit in seenlit or lit.count("\n") < 1:
                        continue
                    seenlit.add(lit)
                    open(os.path.join(seeds_out, "lit%05d.txt" % n), "w").write(lit)
                    n += 1
        print("seed literals: %d" % n)


if __name__ == "__main__":
    main()
