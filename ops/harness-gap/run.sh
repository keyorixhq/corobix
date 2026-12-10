#!/usr/bin/env bash
# run.sh: count the exported functions that `crbx-fz discover` cannot cover, and why.
# Usage: ops/harness-gap/run.sh OUTDIR [NAME=MODULE_DIR ...]
# Default libraries are the four of the AI-HARNESS-1 measurement, read from the
# local module cache (no network: GOPROXY=off). Nothing is fuzzed, no code of
# the libraries is run; the engine is only asked for its inventory.
# Writes OUTDIR/inventory-NAME.json, OUTDIR/functions.tsv, OUTDIR/summary.md,
# OUTDIR/templates.tsv and OUTDIR/templates-summary.md (which template of the
# catalog applies to each non-trivial uncovered function, no model involved)
# and OUTDIR/harness-gap.log (every step, one line each).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out=${1:?usage: run.sh OUTDIR [NAME=MODULE_DIR ...]}
shift
mkdir -p "$out"
log() {
  echo "harness-gap: $*" >&2
  echo "$(date -u +%FT%TZ) $*" >> "$out/harness-gap.log"
}

mod=${GOMODCACHE:-$(go env GOMODCACHE)}
if [ $# -eq 0 ]; then
  set -- \
    "pkcs7=$mod/github.com/digitorus/pkcs7@v0.0.0-20261104125046-a476de3098e4" \
    "jwt-v5=$mod/github.com/golang-jwt/jwt/v5@v5.4.0" \
    "btree=$mod/github.com/google/btree@v1.1.3" \
    "go-toml-v2=$mod/github.com/pelletier/go-toml/v2@v2.4.3"
fi

bin=$out/.bin
mkdir -p "$bin"
log "building crbx-fz and harness-gap into $bin"
(cd "$repo/engine" && go build -o "$bin/crbx-fz" ./cmd/crbx-fz)
(cd "$here" && go build -o "$bin/harness-gap" .)

args=()
for a in "$@"; do
  name=${a%%=*}
  dir=${a#*=}
  if [ ! -d "$dir" ]; then
    log "ERROR $name: module directory $dir not found (not in the module cache?); nothing written for it"
    exit 1
  fi
  log "$name: discover --inventory $dir"
  GOPROXY=off "$bin/crbx-fz" discover --inventory "$dir" > "$out/inventory-$name.json"
  args+=("$name=$dir=$out/inventory-$name.json")
done
log "classifying ${#args[@]} libraries"
"$bin/harness-gap" -out "$out" -templates -hand "$here/hand-verdicts.tsv" "${args[@]}" > "$out/summary.md"
log "done: $out/summary.md, $out/functions.tsv, $out/templates.tsv, $out/templates-summary.md"
