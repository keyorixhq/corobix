#!/usr/bin/env bash
# run-recall3.sh: recall run 3 on pve01 (pre-registration: fuzz-corpus docs/recall-benchmark/experiments/2026-12-09-recall-run3-prereg.md).
# Usage: run-recall3.sh <base dir containing bin/crbx-fz, modcache/, targets.txt and trees/<id>/{vuln,fixed}>
# targets.txt: lines id:symbol:pkgdir ('#' lines ignored); the same file the offline dry run used.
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
TARGETS_FILE=${TARGETS_FILE:-$BASE/targets.txt}
log() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$OUT/run.log"; }
wait_gate() {
  for _ in $(seq 1 10); do
    g=$(bash "$GATE" 2>&1 | tail -2 | tr '\n' ' ')
    case "$g" in *GATE=ALLOW*) return 0 ;; esac
    log "gate DENY: $g"; sleep 30
  done
  return 1
}
log "engine: $($BIN version 2>&1 | head -1); sha256: $(sha256sum "$BIN" | cut -c1-16); go: $(go version)"
grep -v '^#' "$TARGETS_FILE" | while IFS=: read -r id sym pkg; do
  for side in vuln fixed; do
    d=$BASE/trees/$id/$side/$pkg
    tag="$id.$sym.$side"
    if ! wait_gate; then log "$tag NOT STARTED (gate)"; printf '%s\t%s\t%s\tnot_started\n' "$id" "$sym" "$side" >> "$OUT/summary.tsv"; continue; fi
    s=$(date +%s)
    ( cd "$d" && nice -n 10 timeout 900 "$BIN" quick --time 60s --target "$sym" --json . ) > "$OUT/$tag.json" 2> "$OUT/$tag.err"
    rc=$?
    e=$(date +%s)
    log "$tag rc=$rc sec=$((e-s))"
    printf '%s\t%s\t%s\trc=%s\tsec=%s\n' "$id" "$sym" "$side" "$rc" "$((e-s))" >> "$OUT/summary.tsv"
  done
done
log "DONE"
