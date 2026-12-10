#!/usr/bin/env bash
# run.sh: write the per-function model input files of AI-HARNESS-3.
# Usage: ops/ai-harness-3/run.sh OUTDIR
# Reads the four libraries from the local module cache (no network). Parses
# source, never compiles or runs it. Writes OUTDIR/inputs/NN-id.txt,
# OUTDIR/inputs.tsv (ids, sha256), OUTDIR/MANIFEST.sha256, OUTDIR/prepare.log.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out=${1:?usage: run.sh OUTDIR}
mod=${GOMODCACHE:-$(go env GOMODCACHE)}
mkdir -p "$out"
out=$(cd "$out" && pwd)
echo "ai-harness-3: building prepare-inputs" >&2
(cd "$here" && GOPROXY=off go build -o "$out/.prepare-inputs" .)
echo "ai-harness-3: writing inputs into $out" >&2
"$out/.prepare-inputs" -data "$repo/ops/harness-gap/data" -list "$here/functions.tsv" -out "$out" \
  -mod "pkcs7=$mod/github.com/digitorus/pkcs7@v0.0.0-20261104125046-a476de3098e4" \
  -mod "jwt-v5=$mod/github.com/golang-jwt/jwt/v5@v5.4.0" \
  -mod "btree=$mod/github.com/google/btree@v1.1.3" \
  -mod "go-toml-v2=$mod/github.com/pelletier/go-toml/v2@v2.4.3"
rm -f "$out/.prepare-inputs"
echo "ai-harness-3: done, $(wc -l < "$out/MANIFEST.sha256") files in MANIFEST.sha256" >&2
