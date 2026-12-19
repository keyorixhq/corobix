#!/usr/bin/env python3
"""Concatenate PR #169's candidates.tsv with candidates-registry.tsv and recompute class cap and split.

Reads files, writes only --out (default: stdout summary, no file). Nothing is run from any third-party tree.

Usage:
  merge_candidates.py --go-magma DIR [--out FILE] [--keep-reserve]

  --go-magma   directory holding #169's build_candidates.py and candidates.tsv (experiments/go-magma/ of the
               go-magma-1/manifest branch, or of main once #169 is merged)
  --out        write the merged TSV here (columns of #169's candidates.tsv)
  --keep-reserve  do not give #169's class-cap reserve rows back to the pool before re-assigning

Rows with status `duplicate` are kept in the output and never counted (SELECTION-REGISTRY.md). The class cap
and the dev/held-out split are computed by #169's own `assign`, imported from its builder, so the rules stay
its rules. #169 rows with status `reserve` and a class-cap reason are returned to `feasible` first (the
builder does not keep their original status, so `feasible-toolchain` and `feasible-modinit` rows come back as
`feasible`); pass --keep-reserve to leave them out.
"""
import argparse, collections, csv, importlib.util, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def tsv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def counts(rows, pred):
    c = collections.Counter(r["class"] for r in rows if pred(r))
    return ", ".join(f"{k} {v}" for k, v in sorted(c.items())) or "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--go-magma", required=True)
    ap.add_argument("--out")
    ap.add_argument("--keep-reserve", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("gm1_build", os.path.join(a.go_magma, "build_candidates.py"))
    gm1 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gm1)
    base = tsv(os.path.join(a.go_magma, "candidates.tsv"))
    reg = tsv(os.path.join(HERE, "candidates-registry.tsv"))
    cols = list(base[0].keys())
    if list(reg[0].keys()) != cols:
        sys.exit("column mismatch: #169's schema changed; see README.md, section 'If the schema changes'")
    if not a.keep_reserve:
        for r in base:
            if r["status"] == "reserve" and r["reason"].startswith("class-cap"):
                r["status"], r["reason"] = "feasible", "returned from class-cap reserve by merge_candidates.py"
    for r in base + reg:
        r["split"] = "-"
    rows = base + reg
    live = [r for r in rows if r["status"] != "duplicate"]
    gm1.assign(live)
    feas = lambda r: r["status"].startswith("feasible")
    only169 = [r for r in base if r["status"] != "duplicate"]
    print(f"rows: #169 {len(base)}, registry {len(reg)}, duplicates {sum(r['status'] == 'duplicate' for r in rows)}")
    print("feasible by class, all rows:         ", counts(live, feas))
    print("feasible by class, without corobix:  ", counts(live, lambda r: feas(r) and r["found_by"] != "corobix"))
    print("feasible by class, registry only:    ", counts(live, lambda r: feas(r) and r["found_by"] == "corobix"))
    print("reserve (class cap) after merge:     ", counts(live, lambda r: r["status"] == "reserve"))
    sp = collections.Counter((r["split"], r["found_by"] == "corobix") for r in live if feas(r))
    print("split (split, is-registry): ", dict(sorted(sp.items())))
    if a.out:
        with open(a.out, "w", newline="") as f:
            w = csv.DictWriter(f, cols, delimiter="\t", lineterminator="\n")
            w.writeheader(); w.writerows(rows)
        print("wrote", a.out)


if __name__ == "__main__":
    main()
