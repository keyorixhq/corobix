#!/usr/bin/env python3
"""Generate the mutant manifest (JSONL): one line per (file,line,operator) mutant,
with its package path and top-2 covering fuzz targets (by distinct coverage hit,
per-LINE not per-file) looked up from the xref data.

Usage: gen_manifest.py <repo_base> <lines_file> <xref_tsv> <pkg_prefix_map.tsv> > manifest.jsonl
  pkg_prefix_map.tsv: lines of "path_prefix<TAB>package_rel_dir" sorted longest-prefix-first,
  used to derive which Go package a given file belongs to.
"""
import sys
import json
import os
import subprocess

MUT_HOME = os.environ.get("MUT_HOME", os.path.dirname(os.path.abspath(__file__)))
MUTATE_PY = os.path.join(MUT_HOME, "mutate.py")


def load_xref(path):
    # returns dict[(file,line)] = list of (target, count) sorted desc by count
    m = {}
    try:
        with open(path) as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) != 4:
                    continue
                target, file, ln, count = parts
                key = (file, int(ln))
                m.setdefault(key, []).append((target, int(count)))
    except FileNotFoundError:
        pass
    for k in m:
        m[k].sort(key=lambda x: -x[1])
    return m


def pkg_for_file(file, pkgmap):
    # pkgmap: list of (prefix_dir, pkg_rel) -- longest match wins; here we just
    # derive package as the file's own directory (works for this codebase: one
    # package per directory, standard Go layout).
    import os
    return os.path.dirname(file)


def main():
    repo_base, lines_file, xref_tsv = sys.argv[1], sys.argv[2], sys.argv[3]
    xref = load_xref(xref_tsv)
    with open(lines_file) as f:
        pairs = []
        for line in f:
            line = line.strip()
            if not line:
                continue
            file, ln = line.rsplit(":", 1)
            pairs.append((file, int(ln)))

    for file, ln in pairs:
        abspath = f"{repo_base}/{file}"
        try:
            with open(abspath) as fh:
                src_line = fh.readlines()[ln-1].rstrip("\n")
        except Exception:
            continue
        # classify via mutate.py's own logic (import directly for speed)
        sys.path.insert(0, MUT_HOME)
        import mutate
        ops = mutate.classify(src_line)
        pkg = pkg_for_file(file, None)
        targets = [t for t, c in xref.get((file, ln), [])][:2]
        for op in ops:
            print(json.dumps({
                "file": file, "line": ln, "op": op, "pkg": pkg,
                "targets": targets, "has_coverage": len(targets) > 0,
            }))


if __name__ == "__main__":
    main()
