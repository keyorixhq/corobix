#!/usr/bin/env bash
# run-recall-long.sh: recall run 4, long budget, parallel jobs pinned to core pairs (draft design:
# fuzz-corpus docs/recall-benchmark/experiments/2026-12-09-recall-run4-long-draft.md).
# Usage: run-recall-long.sh <base dir with bin/crbx-fz, modcache/, targets.txt, trees/<id>/{vuln,fixed}>
# Env: JOBS (parallel jobs, 2 cores each; default (nproc-2)/2), REPS (default 3), BUDGET (default 10m),
#      MEMMAX (per job, default 6G), ROWS_ONLY (optional file with a subset of targets.txt lines).
# Every job runs on its own copy of the tree, so no two jobs write the same .crbx-fz directory.
# Not for pve01: there is no gate here; the machine is a disposable one.
set -u
BASE=${1:?base dir}
BIN=$BASE/bin/crbx-fz
OUT=$BASE/out-long; mkdir -p "$OUT/work"
NCPU=$(nproc)
JOBS=${JOBS:-$(( (NCPU - 2) / 2 ))}
REPS=${REPS:-3}
BUDGET=${BUDGET:-10m}
MEMMAX=${MEMMAX:-6G}
ROWS=${ROWS_ONLY:-$BASE/targets.txt}
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS= GOWORK=off GOMAXPROCS=2
[ -d "$BASE/modcache" ] && export GOMODCACHE="$BASE/modcache"
log() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$OUT/run.log"; }
log "engine: $($BIN version 2>&1 | head -1); sha256: $(sha256sum "$BIN" | cut -c1-16); go: $(go version); ncpu=$NCPU jobs=$JOBS reps=$REPS budget=$BUDGET"

# One job per (row, side, rep), shuffled so that neighbours differ between repetitions.
grep -v '^#' "$ROWS" | while IFS=: read -r id sym pkg; do
  for side in vuln fixed; do for rep in $(seq 1 "$REPS"); do echo "$id:$sym:$pkg:$side:$rep"; done; done
done | shuf > "$OUT/jobs.txt"
log "$(wc -l < "$OUT/jobs.txt") jobs"

run_job() {  # args: job line, slot
  IFS=: read -r id sym pkg side rep <<< "$1"; slot=$2
  c0=$(( slot * 2 )); c1=$(( slot * 2 + 1 ))
  tag="$id.$sym.$side.rep$rep"
  w="$OUT/work/$tag"; rm -rf "$w"; mkdir -p "$w"
  cp -R "$BASE/trees/$id/$side/." "$w/"
  s=$(date +%s)
  ( cd "$w/$pkg" && systemd-run --scope --quiet -p MemoryMax="$MEMMAX" taskset -c "$c0,$c1" nice -n 10 \
      "$BIN" quick --time "$BUDGET" --target "$sym" --json . ) > "$OUT/$tag.json" 2> "$OUT/$tag.err"
  rc=$?
  e=$(date +%s)
  printf '%s\t%s\t%s\trep%s\trc=%s\tsec=%s\tcpus=%s,%s\n' "$id" "$sym" "$side" "$rep" "$rc" "$((e-s))" "$c0" "$c1" >> "$OUT/summary.tsv"
  log "$tag rc=$rc sec=$((e-s)) cpus=$c0,$c1"
  rm -rf "$w"
}
export -f run_job log
export BASE BIN OUT BUDGET MEMMAX

# Slots are 0..JOBS-1; a job takes the slot of a free worker. xargs -P with the slot derived from a fifo of free slots.
mkfifo "$OUT/slots"; exec 3<>"$OUT/slots"; rm -f "$OUT/slots"
for i in $(seq 0 $((JOBS - 1))); do echo "$i" >&3; done
while read -r job; do
  read -r slot <&3
  ( run_job "$job" "$slot"; echo "$slot" >&3 ) &
done < "$OUT/jobs.txt"
wait
log "DONE"
