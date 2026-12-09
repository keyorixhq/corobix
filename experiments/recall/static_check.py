#!/usr/bin/env python3
"""Static check, no fuzzing: for each benchmark target, does crbx-fz's API inventory list the named
entry-point symbols, and does it call them fuzzable? Runs on the vulnerable tree only."""
import json, os, subprocess, sys

ROOT = os.path.expanduser("~/proj/recall-bench")
BIN = "/tmp/crbx-fz-chain"
SYMS = {  # symbols named by the benchmark entry point (suffix match on the inventory id)
    "B01": ["Unmarshal"], "B02": ["Unmarshal", "Decoder.Decode"],
    "B03": ["ParseSigned", "ParseEncrypted", "ParseSignedCompact", "ParseEncryptedCompact"],
    "B04": ["ParsePublicKey"], "B05": ["Unmarshal", "UnmarshalOptions.Unmarshal"],
    "B06": ["UTF16"], "B07": ["ParseAcceptLanguage", "Parse", "MatchStrings"],
    "B08": ["Parse", "ParseFragment", "ParseFragmentWithOptions"], "B09": ["Decode"],
    "B10": ["NewReader"], "B11": ["Get", "GetMany"],
    "B12": ["Get", "ArrayEach", "EachKey", "Delete"], "B13": ["Delete"],
    "B14": ["ToHTML"], "B15": ["Parser.Inline"], "B16": ["ReadFrom"],
    "B17": ["Parse"], "B18": ["Decoder.Decode"], "B19": ["Compile", "Expr.Evaluate"],
    "B20": ["ParseSigned", "ParseEncrypted"],
}

QUAL = {"B01":"yaml","B02":"yaml","B03":"jose","B04":"ssh","B05":"protojson","B06":"unicode","B07":"language",
        "B08":"html","B09":"tiff","B10":"xz","B11":"gjson","B12":"jsonparser","B13":"jsonparser","B14":"markdown",
        "B15":"parser","B16":"tag","B17":"parser","B18":"index","B19":"xpath","B20":"jose"}

def main():
    man = {r["id"]: r for r in json.load(open(os.path.join(ROOT, "manifest.json")))}
    rows = []
    for tid in sorted(man):
        r = man[tid]
        d = os.path.join(r["vuln"]["dir"], r["pkg_dir"])
        p = subprocess.run([BIN, "discover", "--inventory", d], capture_output=True, text=True,
                           env=dict(os.environ, GOTOOLCHAIN="local", GOWORK="off", GOFLAGS="-mod=mod"))
        if p.returncode != 0 or not p.stdout.strip().startswith("{"):
            rows.append((tid, "-", "ERROR", (p.stderr or p.stdout).strip().replace("\n", " ")[:160]))
            continue
        inv = json.loads(p.stdout)
        syms = inv["symbols"]
        for want in SYMS[tid]:
            hit = [s for s in syms if s["id"] == QUAL[tid] + "." + want]
            if not hit:
                rows.append((tid, want, "not_in_inventory", ""))
            for s in hit:
                rows.append((tid, s["id"], s["status"], (s.get("reason") or "")[:140]))
    print("id\tsymbol\tinventory_status\treason")
    for r in rows:
        print("\t".join(r))

main()
