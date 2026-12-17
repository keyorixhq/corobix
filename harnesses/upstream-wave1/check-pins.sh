#!/usr/bin/env bash
# check-pins.sh — machine check that each wave-1 harness module builds the
# library under test with EXACTLY the dependency versions the consumer binary
# links, not merely the right top-level version.
#
# Why: `go mod tidy` in a small harness module resolves indirect deps to the
# minimum its own graph needs, which can be lower than the consumer's build
# (observed: golang.org/x/text v0.39.0 in the SCRAM harness vs Keyorix's
# v0.43.0 — and stringprep's NFKC comes from x/text). A harness that silently
# tests a different x/text is testing a different SASLprep.
#
# Usage: check-pins.sh [--fix] [--no-vet] [harness-dir...]   (default: every dir with a go.mod)
#   --fix: `go get module@reference-version` for each mismatch, then re-check
#          (the re-check is what decides the exit status).
# Each harness declares its reference in a first-line-of-go.mod-free way: a
# file named PINS next to go.mod containing the pins/*.tsv basename to use.
#
# Rule: for every module present in BOTH the harness build list and the
# reference list, versions must be equal. Modules only in the harness (e.g.
# fuzzcorpus/fuzzguard) are ignored; modules only in the reference are
# irrelevant to this harness. Exit 1 on any mismatch.
#
# Build check: after the versions match, `go vet ./...` must pass in the
# harness (it compiles the package and its tests). `--fix` runs `go get`, which
# does not add go.sum entries for a module newly pulled into the graph, so a pin
# that matches can still leave a harness that does not build (seen with
# kin-openapi v0.154.0 -> go.yaml.in/yaml/v4). Skip with --no-vet.
#
# What it does not check: build tags, and replace directives inside the
# reference repo (pins/*.tsv records them as `=>` columns; none apply to the
# wave-1 libraries).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fix=0
vet=1
while [ $# -gt 0 ]; do
  case "$1" in
    --fix) fix=1; shift ;;
    --no-vet) vet=0; shift ;;
    *) break ;;
  esac
done
dirs=("$@")
if [ ${#dirs[@]} -eq 0 ]; then
  for d in "$here"/*/; do [ -f "$d/go.mod" ] && dirs+=("${d%/}"); done
fi
fail=0
for d in "${dirs[@]}"; do
  if [ -f "$d/NOPINS" ]; then continue; fi  # tool module, not a harness
  if [ ! -f "$d/PINS" ]; then
    echo "MISSING $d/PINS"; fail=1; continue
  fi
  # PINS lists one or more reference files, in priority order. A harness
  # holding libraries from two consumers (a differential target) names both;
  # a module both references contain at DIFFERENT versions may match either
  # (one module graph can only hold one), and --fix picks the first-listed.
  refs=()
  for r in $(cat "$d/PINS"); do refs+=("$here/pins/$r"); done
  ref="${refs[*]}"
  missing=0
  for r in "${refs[@]}"; do [ -f "$r" ] || { echo "MISSING reference $r"; missing=1; }; done
  [ $missing -eq 0 ] || { fail=1; continue; }
  compare() {
    local got
    got="$(GOWORK=off go -C "$d" list -m -f '{{.Path}}{{"\t"}}{{.Version}}' all)"
    awk -F'\t' 'FILENAME != "-" { if ($3 != "=>") { ok[$1 SUBSEP $2]=1; if (!($1 in first)) first[$1]=$2 }; next }
               ($1 in first) && $2 != "" && !(($1 SUBSEP $2) in ok) { printf "  %s harness=%s reference=%s\n", $1, $2, first[$1] }' \
      "${refs[@]}" - < <(printf '%s\n' "$got")
  }
  mism="$(compare)"
  # an upgrade can pull a new module into the graph below the reference
  # version, so repeat until stable (bounded)
  round=0
  while [ -n "$mism" ] && [ $fix -eq 1 ] && [ $round -lt 5 ]; do
    # shellcheck disable=SC2046
    GOWORK=off go -C "$d" get $(printf '%s\n' "$mism" | awk '{ sub("reference=", "", $3); print $1 "@" $3 }')
    mism="$(compare)"
    round=$((round + 1))
  done
  names="$(for r in "${refs[@]}"; do basename "$r"; done | tr '\n' ' ')"
  if [ -n "$mism" ]; then
    echo "MISMATCH $(basename "$d") vs ${names}:"; echo "$mism"; fail=1
  else
    echo "ok       $(basename "$d") vs ${names}"
    if [ $vet -eq 1 ]; then
      if ! vetout="$(GOWORK=off go -C "$d" vet ./... 2>&1)"; then
        echo "VET FAIL $(basename "$d"):"; printf '%s\n' "$vetout" | head -15 | sed 's/^/  /'; fail=1
      fi
    fi
  fi
done
exit $fail
