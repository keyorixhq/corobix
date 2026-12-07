#!/usr/bin/env bash
# coverage-map.sh — replay EXISTING fuzz corpora (no live fuzzing) and report
# per-function coverage against real library code.
#
# This is the mechanical, cheap step 1 of the review-first-then-hammer
# methodology: find 0%-covered-but-reachable functions before spending any
# adversarial-review or live-fuzzing time on a library. It has already picked
# out the highest-value target in every library looked at this campaign
# (pkcs7/verify.go, goxmldsig's entire package, webauthn's attestation
# handlers, jwt's claims validators) — this script exists so that keeps being
# a 30-second command instead of a hand-rolled copy/run/cleanup dance each time.
#
# What it does NOT do, on purpose: build a structural generator/valid seed for
# whatever 0%-covered function it finds (that needs real understanding of the
# specific library's format — pkcs7's CBC malleability trick, the KEM ASN.1
# remarshal, a future SAML/XML-DSig signed-response builder — none of that
# generalizes into a flag), and it does NOT do the adversarial spec review
# itself. Both of those stay manual by design.
#
# Usage:
#   coverage-map.sh <module-dir> <coverpkg-list> <target1>=<corpus-dir1> [<target2>=<corpus-dir2> ...]
#
#   <module-dir>     Go module containing the fuzz target(s) (has its own go.mod)
#   <coverpkg-list>  comma-separated import paths to measure coverage of
#   <target>=<dir>   one or more "FuzzName=path/to/stored/corpus/dir" pairs.
#                    Corpus dirs are copied into <module-dir>/testdata/fuzz/<target>/
#                    for the replay and ALWAYS removed again afterward (trap),
#                    win or lose — this script never leaves testdata/fuzz behind
#                    and never commits anything.
#
# Output: per-function `go tool cover -func` report on stdout. With more than
# one target, profiles are merged first (gocovmerge, mode: set) so the report
# reflects the UNION of what all listed targets reach — matching how the
# pkcs7 coverage map combined FuzzRFC3161Anchor + FuzzVerifyReceipt +
# FuzzDigitorusPKCS7BoundedWork into one picture.
#
# Never runs `-fuzz` — this is replay-only (`go test -run=...`), zero fuzzing
# CPU, safe to run against a library you haven't reviewed yet.
#
# Example (this is exactly the SAML check run manually earlier this session):
#   coverage-map.sh harnesses/libs \
#     github.com/crewjam/saml,github.com/russellhaering/goxmldsig,github.com/beevik/etree \
#     FuzzSAMLParseXMLResponse=corpus/libs/keyorix-libs-fuzz/FuzzSAMLParseXMLResponse

set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "usage: $0 <module-dir> <coverpkg-list> <target1>=<corpus-dir1> [<target2>=<corpus-dir2> ...]" >&2
  exit 1
fi

MODULE_DIR="$1"; shift
COVERPKG="$1"; shift

if [ ! -f "$MODULE_DIR/go.mod" ]; then
  echo "error: $MODULE_DIR/go.mod not found — is this a Go module directory?" >&2
  exit 1
fi

WORK=$(mktemp -d)
CREATED_DIRS=()

cleanup() {
  local d
  for d in "${CREATED_DIRS[@]:-}"; do
    [ -n "$d" ] && rm -rf "$d"
  done
  rmdir "$MODULE_DIR/testdata/fuzz" 2>/dev/null || true
  rmdir "$MODULE_DIR/testdata" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

PROFILES=()
i=0
for pair in "$@"; do
  target="${pair%%=*}"
  corpus_dir="${pair#*=}"
  if [ "$target" = "$pair" ]; then
    echo "error: expected TargetName=corpus-dir, got: $pair" >&2
    exit 1
  fi
  if [ ! -d "$corpus_dir" ]; then
    echo "error: corpus dir not found: $corpus_dir" >&2
    exit 1
  fi

  dest="$MODULE_DIR/testdata/fuzz/$target"
  mkdir -p "$dest"
  CREATED_DIRS+=("$dest")
  # Corpus dirs here are trusted (part of this repo), so a plain glob copy is fine.
  find "$corpus_dir" -maxdepth 1 -type f -exec cp {} "$dest"/ \;

  i=$((i + 1))
  profile="$WORK/profile_$i.out"
  echo "== replaying $target (from $corpus_dir) ==" >&2
  go -C "$MODULE_DIR" test ./... -run="^${target}\$" -coverpkg="$COVERPKG" -coverprofile="$profile" >&2
  PROFILES+=("$profile")
done

if [ "${#PROFILES[@]}" -eq 1 ]; then
  MERGED="${PROFILES[0]}"
else
  MERGED="$WORK/merged.out"
  echo "== merging ${#PROFILES[@]} profiles ==" >&2
  go run github.com/wadey/gocovmerge@latest "${PROFILES[@]}" 2>/dev/null | tail -n +3 > "$WORK/merged_body.out"
  {
    echo "mode: set"
    cat "$WORK/merged_body.out"
  } > "$MERGED"
fi

echo "== per-function coverage (0.0% entries are the signal to read first) ==" >&2
go -C "$MODULE_DIR" tool cover -func="$MERGED"
