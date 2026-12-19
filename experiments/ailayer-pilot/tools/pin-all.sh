#!/usr/bin/env bash
# pin-all.sh <library>
#
# Runs pin.sh for every kept advisory of <library> and writes
# <library>/pin-verification.tsv (library, go id, `git rev-parse HEAD` of the
# checked-out vulnerable commit). Fails on the first advisory that does not
# check out to the recorded hash.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

lib="${1:-}"
[ -n "$lib" ] || die "usage: pin-all.sh <kin-openapi|go-jose>"
lib_meta "$lib"
out="$LIB_DIR/pin-verification.tsv"
ids="$(awk -F'\t' 'NR>1 {print $2}' "$LIB_DIR/pins.tsv")"
[ -n "$ids" ] || die "no kept pins in $LIB_DIR/pins.tsv"

printf 'library\tgo_id\trev_parse_head\n' >"$out"
for id in $ids; do
  "$TOOLS_DIR/pin.sh" "$lib" "$id" 2>/dev/null >>"$out" || die "pin.sh failed for $id (run it directly to see why)"
  say "pinned $id"
done
say "wrote $out ($(($(wc -l <"$out") - 1)) advisories)"
