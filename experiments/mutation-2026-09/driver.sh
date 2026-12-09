#!/usr/bin/env bash
# driver.sh REPO BASE_DIR MANIFEST_JSONL RESULTS_DIR [K]
# Runs process_one.py for every manifest line, K at a time (default 1).
# Resumable: process_one.py skips a mutant whose done-marker exists.
# This is a rewrite: the original driver of the 2026-09 campaign was not kept
# in the archive. It only does what triage_reverify.py and the README need.
set -uo pipefail
MUT_HOME="${MUT_HOME:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
export MUT_HOME
REPO="${1:?repo name}"; BASE="${2:?base dir}"; MANIFEST="${3:?manifest}"; RESULTS="${4:?results dir}"; K="${5:-1}"
mkdir -p "$RESULTS/rows" "$RESULTS/done" "$RESULTS/work"
export REPO BASE RESULTS
# one JSON object per line; passed as a single argument to process_one.py
grep -v '^[[:space:]]*$' "$MANIFEST" | tr '\n' '\0' \
  | xargs -0 -P "$K" -I{} python3 "$MUT_HOME/process_one.py" "$REPO" "$BASE" "$RESULTS" '{}'
echo "driver: $(ls "$RESULTS/done" | wc -l | tr -d ' ') mutants done in $RESULTS"
