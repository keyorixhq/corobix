#!/usr/bin/env bash
# measure.sh LABEL ENGINE_DIR [IDS...]
# Offline, no fuzzing. For each benchmark entry: copy the vulnerable tree, write and validate the
# harness of its target with the generator in ENGINE_DIR, run ONLY the seed corpus of that harness
# with statement coverage of the entry's package, print one TSV row per entry:
#   id  target  status  coverage_pct  seeds  gen_ms  test_result  note  seed_hit
# seeds = literal starting inputs left in the seed file after validation (seed-crash pruning removes lines);
# seed_hit = what validation reports when it had to leave failing starting inputs out (empty = none)
# Env: STAGE (default /mnt/data/recall3-stage/recall3), WORK (workspace for copies and the built gen),
#      TARGETS_FILE (id:symbol:pkgdir lines; the first line of an id is used).
# Does NOT verify: that coverage means findings; that seeds are not crashing beyond what go test shows.
set -u
LABEL=${1:?label}; ENGINE=$(cd "${2:?engine dir}" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
STAGE=${STAGE:-/mnt/data/recall3-stage/recall3}
WORK=${WORK:-/mnt/data/wave8/ESEED2/work}
TARGETS_FILE=${TARGETS_FILE:-$STAGE/targets.txt}
export GOCACHE=${GOCACHE:-/mnt/data/wave8/ESEED2/gocache} TMPDIR=${TMPDIR:-/dev/shm/wave8-ESEED2} GOMAXPROCS=2 GOTOOLCHAIN=local
mkdir -p "$WORK/$LABEL" "$TMPDIR"
# 1. build the driver against ENGINE (module cache of our own, tools from the local download cache, offline)
B=$WORK/$LABEL/_gen; rm -rf "$B"; mkdir -p "$B"
cp "$HERE/gen/main.go.tmpl" "$B/main.go"
sed "s#@ENGINE@#$ENGINE#" "$HERE/go.mod.tmpl" > "$B/go.mod"; cp "$ENGINE/go.sum" "$B/go.sum"
( cd "$B" && GOMODCACHE=/mnt/data/wave8/ESEED2/gomod GOPROXY=file:///root/go/pkg/mod/cache/download GOSUMDB=off GOFLAGS=-mod=mod \
    nice -n 10 go build -o "$WORK/$LABEL/gen" . ) || { echo "driver build failed" >&2; exit 2; }
# 2. the trees are built with the recall-3 module cache, proxy off
export GOMODCACHE=$STAGE/modcache GOPROXY=off GOFLAGS= GOWORK=off
want=" $* "
awk -F: '!/^#/ && !s[$1]++ {print}' "$TARGETS_FILE" | while IFS=: read -r id sym pkg; do
  if [ $# -gt 0 ] && [[ "$want" != *" $id "* ]]; then continue; fi
  T=$WORK/$LABEL/$id; rm -rf "$T"; cp -a "$STAGE/trees/$id/vuln" "$T"; chmod -R u+w "$T"
  js=$(cd "$T" && timeout 600 nice -n 10 "$WORK/$LABEL/gen" "$T" "$sym" 2>"$WORK/$LABEL/$id.generr")
  st=$(printf '%s' "$js" | sed -n 's/.*"status":"\([^"]*\)".*/\1/p')
  note=$(printf '%s' "$js" | sed -n 's/.*"note":"\([^"]*\)".*/\1/p' | cut -c1-80)
  ms=$(printf '%s' "$js" | sed -n 's/.*"gen_ms":\([0-9]*\).*/\1/p')
  sh=$(printf '%s' "$js" | sed -n 's/.*"seed_hit":"\([^"]*\)".*/\1/p' | cut -c1-120)
  pp=$(printf '%s' "$js" | sed -n 's/.*"pkgpath":"\([^"]*\)".*/\1/p')
  hd=$(printf '%s' "$js" | sed -n 's/.*"dir":"\([^"]*\)".*/\1/p')
  fn=$(printf '%s' "$js" | sed -n 's/.*"func":"\([^"]*\)".*/\1/p')
  cov=NA; res=NA; seeds=NA
  if [ -n "$fn" ] && [ -d "$T/$hd" ]; then
    seeds=$(grep -c '^\s*\[\]byte(' "$T/$hd/crbxfz_seeds_test.go" 2>/dev/null)
    out=$WORK/$LABEL/$id.cover.txt
    ( cd "$T/$hd" && timeout 600 nice -n 10 go test -count=1 -run "^$fn\$" -cover -coverpkg="$pp" . ) >"$out" 2>&1
    if grep -q '^ok' "$out"; then res=PASS; elif grep -q '^FAIL\|^--- FAIL\|^panic' "$out"; then res=FAIL; else res=ERR; fi
    c=$(sed -n 's/.*coverage: \([0-9.]*\)% of statements.*/\1/p' "$out" | head -1); [ -n "$c" ] && cov=$c
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$sym" "${st:-none}" "$cov" "$seeds" "${ms:-NA}" "$res" "$note" "$sh"
done
