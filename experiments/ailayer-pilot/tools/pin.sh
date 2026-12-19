#!/usr/bin/env bash
# pin.sh <library> <advisory-id>
#
# Checks out the vulnerable commit of one kept advisory (the parent of the
# earliest fix commit, recorded in <library>/pins.tsv) by hash into
#   $AILAYER_SCRATCH/pins/<library>/<go-id>/      (default: <repo>/.scratch/...)
# and prints `git rev-parse HEAD` for it. <advisory-id> may be the Go id
# (GO-2026-6769), the GHSA id or the CVE id.
#
# Checks made (the script fails if one does not hold):
#   - HEAD equals the vulnerable_commit recorded in pins.tsv;
#   - no fix commit of the advisory is an ancestor of HEAD.
# The checkout is a plain work tree: nothing in it is built or run here.
# Do not run two pin.sh calls in parallel for one library (they share the
# mirror's HEAD).
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

lib="${1:-}"
adv="${2:-}"
[ -n "$lib" ] && [ -n "$adv" ] || die "usage: pin.sh <kin-openapi|go-jose> <advisory-id>"
lib_meta "$lib"

pins="$LIB_DIR/pins.tsv"
[ -f "$pins" ] || die "missing $pins (run advisories.sh $lib first)"

row="$(awk -F'\t' -v a="$adv" 'NR>1 && ($2==a || $3==a || $4==a)' "$pins")"
[ -n "$row" ] || die "advisory '$adv' is not a kept pin for $lib (see $pins)"
[ "$(printf '%s\n' "$row" | wc -l | tr -d ' ')" = 1 ] || die "advisory '$adv' matches more than one row"

go_id="$(printf '%s' "$row" | cut -f2)"
fixes="$(printf '%s' "$row" | cut -f9)"
want="$(printf '%s' "$row" | cut -f11)"
rel="$(printf '%s' "$row" | cut -f12)"
[ -n "$want" ] || die "$go_id has no vulnerable_commit in $pins"

ensure_bare "$lib"
dst="$AILAYER_SCRATCH/pins/$lib/$go_id"
mkdir -p "$dst"
say "checking out $go_id vulnerable commit $want (nearest release before: ${rel:-none}) into $dst"
GIT_INDEX_FILE="$dst.index" git --git-dir="$BARE" --work-tree="$dst" checkout -q -f --detach "$want"

head="$(git --git-dir="$BARE" rev-parse HEAD)"
[ "$head" = "$want" ] || die "$go_id: HEAD $head != recorded $want"
for fx in ${fixes//,/ }; do
  if git --git-dir="$BARE" merge-base --is-ancestor "$fx" "$head"; then
    die "$go_id: fix commit $fx is already in the checked-out tree"
  fi
done
printf '%s\n' "$head" >"$dst/.pinned-commit"
say "$go_id ok: HEAD=$head, fix commits not in tree"
printf '%s\t%s\t%s\n' "$lib" "$go_id" "$head"
