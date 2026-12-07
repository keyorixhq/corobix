#!/usr/bin/env python3
"""Summarise archdiff report-*.json files into one markdown table.

  summarize.py WORKROOT [WORKROOT ...]     (each contains <adapter>/report-<adapter>.json)
"""
import glob, json, os, sys

rows = []
for root in sys.argv[1:]:
    for f in sorted(glob.glob(os.path.join(root, "*", "report-*.json"))):
        r = json.load(open(f))
        nv = len(r["variants"])
        for t, e in r["targets"].items():
            cls = sorted(set(x["cls"].split()[0] for x in e["findings"])) or ["-"]
            rows.append((r["adapter"], t, os.path.basename(root.rstrip("/")), e["inputs"], e["depth"], nv, e["candidates"], ",".join(cls),
                         ",".join("%s=%s" % kv for kv in sorted(r["not_run"].items())) or "-"))
print("| adapter | target | pass | inputs | depth | variants | flagged inputs | classes | not run |")
print("|---|---|---|---|---|---|---|---|---|")
for row in rows:
    print("| %s | %s | %s | %d | %.2f | %d | %d | %s | %s |" % row)
