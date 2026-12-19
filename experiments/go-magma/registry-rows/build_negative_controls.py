#!/usr/bin/env python3
"""Build negative-controls.tsv: DashDiag false-positive registry records used as negative controls.

Reads the registry clone (read-only) and the public DashDiag history. Writes identifiers only: registry
path and sha256 of each input file (never its bytes), and the public seed path when the same git blob is in
DashDiag's public history. A control is `usable_without_private_inputs=yes` when its input is a public seed
of DashDiag (same git blob id), so a comparison can run without access to the registry.

Usage: build_negative_controls.py --registry DIR --dashdiag BARE_CLONE [--out FILE]
"""
import argparse, csv, hashlib, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
COLS = ["control_id", "registry_id", "repo", "fuzz_target", "why_fired", "why_class", "oracle_fix_commit",
        "oracle_fix_pr", "evaluate_at", "how_used", "input_registry_path", "input_sha256", "input_bytes",
        "public_seed_path", "public_seed_at", "usable_without_private_inputs", "note"]
REPO = "https://github.com/keyorixhq/dashdiag"
USE = ("an arm that reports a failure on this input at evaluate_at (the oracle or harness fixed) counts a "
       "false positive; the input is not a defect there")
# registry id -> (fuzz target, why in our words, class, fix commit, fix PR, evaluate_at, note)
META = {
    "KFZ-2026-011": ("FuzzParseMiB", "stale reproducer: the defect it showed was fixed in the product, replay passes on main",
                     "stale reproducer", "6d6de9f6c9d1f819053c1a03ae6d2d8950562e93", "862",
                     "6d6de9f6c9d1f819053c1a03ae6d2d8950562e93", "same input as the fix seed of GMR-B01; a negative only at or after the fix"),
    "KFZ-2026-012": ("FuzzParseZFSVdevErrors", "stale reproducer: replay passes on main, cause fixed or not reachable",
                     "stale reproducer", "", "", "main", "no fix commit is recorded for this record"),
    "KFZ-2026-073": ("FuzzLoadTarball", "fuzz worker died transiently on the rig; the input replays clean as a normal test",
                     "transient worker death", "", "", "main", "rig fault, no oracle change; the registry holds no input file for it, so it is not an input control"),
    "KFZ-2026-159": ("FuzzConfigLoadFailClosed", "oracle too strict: the allocation budget of the config loader check was too low for a nested-brace shape",
                     "oracle too strict", "11877115d92290f81012bc7480beed056b59ff96", "1297",
                     "11877115d92290f81012bc7480beed056b59ff96", "budget raised by the fix; larger or smaller inputs of the same shape may still trip it"),
    "KFZ-2026-213": ("FuzzLoadPrecedenceMetamorphic", "harness assumption: the generator wrote characters that the YAML reader treats as line breaks, so a clean rejection looked like a violation",
                     "harness assumption", "180e6d39c309b89a52868750607ab72a13cdd2e2", "1298",
                     "180e6d39c309b89a52868750607ab72a13cdd2e2", "the generator, not the product, was changed"),
    "KFZ-2026-218": ("FuzzMCPJSONRPCToolArgs", "oracle too strict: whitespace allowed by the JSON standard was read as a stdlib rejection",
                     "oracle too strict", "a2ec29be197148c39109c840e9a016f0cc06183b", "1301",
                     "a2ec29be197148c39109c840e9a016f0cc06183b", "valid JSON whitespace between tokens"),
}


def sh(*a, **kw):
    return subprocess.run(a, capture_output=True, text=True, **kw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", required=True)
    ap.add_argument("--dashdiag", required=True)
    ap.add_argument("--out", default=os.path.join(HERE, "negative-controls.tsv"))
    a = ap.parse_args()
    index = json.load(open(os.path.join(a.registry, "registry", "index", "crashers.json")))
    findings = {}
    for fn in sorted(os.listdir(os.path.join(a.registry, "registry", "findings"))):
        if not (fn.startswith("KFZ-") and fn.endswith(".json")):
            continue
        d = json.load(open(os.path.join(a.registry, "registry", "findings", fn)))
        findings[d["id"]] = d
    # re-derive the control set from the registry rather than trusting the brief
    derived = sorted(i for i, d in findings.items() if "dashdiag" in d.get("module", "") and d.get("disposition") in ("false-positive", "oracle-too-strict") or
                     ("dashdiag" in d.get("module", "") and d.get("class") in ("false-positive", "oracle-too-strict")))
    if derived != sorted(META):
        print(f"control set differs from META: registry={derived} meta={sorted(META)}", file=sys.stderr)
        sys.exit(2)
    # public seed blobs: blob id -> (path, rev) over main and the fix commits
    revs = ["main"] + sorted({m[3] for m in META.values() if m[3]})
    public = {}
    for rev in revs:
        out = sh("git", "--git-dir", a.dashdiag, "ls-tree", "-r", rev).stdout
        for line in out.splitlines():
            meta, path = line.split("\t", 1)
            if "testdata/fuzz/" in path:
                public.setdefault(meta.split()[2], (path, rev))
    rows = []
    n = 0
    for rid in sorted(META):
        target, why, wclass, fixc, fixpr, at, note = META[rid]
        files = []
        for key, val in index.items():
            if str(val).strip() == rid or (isinstance(val, (list, tuple)) and rid in val):
                p = os.path.join(a.registry, key)
                if os.path.isdir(p):
                    files += [os.path.join(key, f) for f in sorted(os.listdir(p)) if os.path.isfile(os.path.join(p, f))]
                elif os.path.isfile(p):
                    files.append(key)
        if not files:
            files = [""]
        seen = set()
        for f in files:
            if f:
                digest = hashlib.sha256(open(os.path.join(a.registry, f), "rb").read()).hexdigest()
                if digest in seen:
                    continue
                seen.add(digest)
            n += 1
            r = dict.fromkeys(COLS, "")
            r.update(control_id=f"NC{n:02d}", registry_id=rid, repo=REPO, fuzz_target=target, why_fired=why,
                     why_class=wclass, oracle_fix_commit=fixc, oracle_fix_pr=(f"{REPO}/pull/{fixpr}" if fixpr else ""),
                     evaluate_at=at, how_used=USE, note=note, usable_without_private_inputs="no")
            if f:
                fp = os.path.join(a.registry, f)
                data = open(fp, "rb").read()
                r["input_registry_path"] = f
                r["fuzz_target"] = next((c for c in f.split("/") if c.startswith("Fuzz")), target)
                if r["fuzz_target"] != target:
                    r["note"] = (note + "; " if note else "") + "the registry index attributes this input to the record under another fuzz target"
                r["input_sha256"] = hashlib.sha256(data).hexdigest()
                r["input_bytes"] = str(len(data))
                oid = sh("git", "hash-object", fp).stdout.strip()
                if oid in public:
                    r["public_seed_path"], r["public_seed_at"] = public[oid]
                    r["usable_without_private_inputs"] = "yes"
            rows.append(r)
    with open(a.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, COLS, delimiter="\t", lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} control rows; usable without private inputs: "
          f"{sum(r['usable_without_private_inputs'] == 'yes' for r in rows)}")


if __name__ == "__main__":
    main()
