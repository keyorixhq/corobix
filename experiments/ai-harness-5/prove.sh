#!/usr/bin/env bash
# Prove every planted defect real: its witness test passes on the clean library
# and fails with the patch applied. Runs witnesses only (no fuzzing, no harness).
#
# usage: prove.sh <clean-libs-dir> <work-dir> [Pnn ...]
#   <clean-libs-dir>  output of mkclean.sh
#   <work-dir>        scratch dir for per-defect copies (must not exist per defect)
# Result: one line per defect "Pnn clean=pass|FAIL patched=fail|PASS verdict=PROVEN|NOT-PROVEN"
# written to stdout and <work-dir>/proof.tsv.
set -u

here="$(cd "$(dirname "$0")" && pwd)"
clean="${1:?usage: prove.sh <clean-libs-dir> <work-dir> [Pnn ...]}"
work="${2:?usage: prove.sh <clean-libs-dir> <work-dir> [Pnn ...]}"
shift 2
ids=("$@")
if [ ${#ids[@]} -eq 0 ]; then
  ids=(P01 P02 P03 P04 P05 P06 P07 P08 P09 P10 P11 P12 P13 P14 P15 P16 P17 P18 P19 P20)
fi

# the machine-wide GOFLAGS carries -trimpath; irrelevant here but keep it out
export GOFLAGS=""
mkdir -p "$work"
: > "$work/proof.tsv"

lib_of() {
  case "$1" in
    P0[1-8]) echo pkcs7 ;;
    P09|P1[0-6]) echo jwt ;;
    P1[7-9]|P20) echo toml ;;
  esac
}

for id in "${ids[@]}"; do
  lib="$(lib_of "$id")"
  d="$work/$id"
  if [ -e "$d" ]; then
    echo "prove: $d exists, refusing to overwrite" >&2
    exit 2
  fi
  mkdir -p "$d"
  cp -R "$clean/$lib" "$d/$lib"
  # stored as .go.txt in the repo (no go.mod above it, so repo-wide build/lint ignore it)
  cp "$here/witness/$lib/heldout_witness_test.go.txt" "$d/$lib/heldout_witness_test.go"
  run="^TestHeldout${id}\$"

  ( cd "$d/$lib" && go test -tags heldout_witness -count=1 -run "$run" . ) > "$d/clean.log" 2>&1
  c=$?
  if ! ( cd "$d/$lib" && patch -p1 --silent < "$here/patches/$id.patch" ) > "$d/patch.log" 2>&1; then
    echo "prove: $id patch does not apply, see $d/patch.log" >&2
    printf '%s\tpatch-fail\t-\tNOT-PROVEN\n' "$id" >> "$work/proof.tsv"
    continue
  fi
  ( cd "$d/$lib" && go test -tags heldout_witness -count=1 -run "$run" . ) > "$d/patched.log" 2>&1
  p=$?

  cs=pass; [ $c -ne 0 ] && cs=FAIL
  ps=fail; [ $p -eq 0 ] && ps=PASS
  v=NOT-PROVEN; [ $c -eq 0 ] && [ $p -ne 0 ] && v=PROVEN
  printf '%s\tclean=%s\tpatched=%s\t%s\n' "$id" "$cs" "$ps" "$v" | tee -a "$work/proof.tsv"
done
