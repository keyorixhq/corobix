#!/usr/bin/env bash
# run-recall.sh: first recall run on pve01 (see docs/experiments/2026-12-09-recall-run-prereg.md).
# Usage: run-recall.sh <base dir containing bin/crbx-fz and trees/<id>/{vuln,fixed}> 
# The caller (a person) has already stopped or accepted the rotation. This script only waits on the gate.
set -u
BASE=${1:?base dir}
BIN=$BASE/bin/crbx-fz
GATE=${GATE:-/mnt/data/wave8/gate.sh}
OUT=$BASE/out; mkdir -p "$OUT"
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS= GOWORK=off GOMAXPROCS=2
# The harness is its own module and does not see the tree's vendor/ dir; old modules need their
# dependency graph files in a module cache (GOPROXY stays off). Filled by hand from a machine that has them.
[ -d "$BASE/modcache" ] && export GOMODCACHE="$BASE/modcache"
TARGETS=${TARGETS:-"B04:ssh.ParsePublicKey:ssh B07:language.ParseAcceptLanguage:language B08:html.Parse:html B09:tiff.Decode:tiff B10:xz.NewReader:. B11:gjson.Get:. B19:xpath.Compile:."}
log() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$OUT/run.log"; }
wait_gate() {
  for _ in $(seq 1 10); do
    g=$(bash "$GATE" 2>&1 | tail -2 | tr '\n' ' ')
    case "$g" in *GATE=ALLOW*) return 0 ;; esac
    log "gate DENY: $g"; sleep 30
  done
  return 1
}
log "engine: $($BIN version 2>&1 | head -1); go: $(go version)"
for t in $TARGETS; do
  id=${t%%:*}; rest=${t#*:}; sym=${rest%%:*}; pkg=${rest#*:}
  for side in vuln fixed; do
    d=$BASE/trees/$id/$side/$pkg
    if ! wait_gate; then log "$id $side NOT STARTED (gate)"; echo "$id $side not_started" >> "$OUT/summary.tsv"; continue; fi
    s=$(date +%s)
    ( cd "$d" && nice -n 10 timeout 900 "$BIN" quick --time 60s --target "$sym" --json . ) > "$OUT/$id.$side.json" 2> "$OUT/$id.$side.err"
    rc=$?
    e=$(date +%s)
    log "$id $side $sym rc=$rc sec=$((e-s))"
    printf '%s\t%s\t%s\trc=%s\tsec=%s\n' "$id" "$side" "$sym" "$rc" "$((e-s))" >> "$OUT/summary.tsv"
  done
done
log "DONE"
