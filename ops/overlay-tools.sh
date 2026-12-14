#!/usr/bin/env bash
# overlay-tools.sh TOOLS_DIR CORPUS_DIR — put the registry tools from the corobix-private checkout into a
# fuzz-corpus snapshot, so the snapshot runs the code that lives here and not a stale copy in the data repo.
# Copied: registry/*.py, registry/*.sh, registry/*.json (tool configuration), registry/tests, harnesses/, scripts/. Never touched: registry/findings,
# index, notes, VIEW.md (data). A snapshot that already has its own copy of the code is overwritten, so the
# result is the same before and after the code is removed from fuzz-corpus.
set -euo pipefail
T=${1:?tools dir}; C=${2:?corpus dir}
[ -f "$T/registry/fz.py" ] && [ -d "$T/harnesses" ] || { echo "overlay-tools: $T has no registry/fz.py or harnesses/" >&2; exit 1; }
[ -d "$C/registry" ] || { echo "overlay-tools: $C is not a fuzz-corpus snapshot (no registry/)" >&2; exit 1; }
cp -p "$T"/registry/*.py "$T"/registry/*.sh "$C/registry/"
# top-level registry/*.json is tool configuration (lifecycle_table.json, read by fz_lifecycle.py), not data: records live in registry/findings
for j in "$T"/registry/*.json; do [ -f "$j" ] && cp -p "$j" "$C/registry/"; done
rm -rf "$C/registry/tests" "$C/harnesses" "$C/scripts"
cp -a "$T/registry/tests" "$C/registry/tests"
cp -a "$T/harnesses" "$C/harnesses"
[ -d "$T/scripts" ] && cp -a "$T/scripts" "$C/scripts"
find "$C" -name __pycache__ -type d -prune -exec rm -rf {} +
echo "overlay-tools: tools from $T (commit $(git -C "$T" rev-parse --short HEAD 2>/dev/null || echo ?)) placed in $C"
