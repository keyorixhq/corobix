#!/usr/bin/env bash
# apimap.sh <library>
#
# Builds <library>/api-<version>.tsv for each distinct version in
# <library>/versions.tsv (the version Keyorix uses and the latest release):
# every exported function and method, from an AST walk of the module source in
# the Go module cache. Nothing is compiled or run from the library; only the
# small apimap tool in tools/gotools is built.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

lib="${1:-}"
[ -n "$lib" ] || die "usage: apimap.sh <kin-openapi|go-jose>"
lib_meta "$lib"

say "building tools/gotools/apimap"
mkdir -p "$AILAYER_SCRATCH/bin"
(cd "$TOOLS_DIR/gotools" && go build -o "$AILAYER_SCRATCH/bin/apimap" ./apimap)

# The source of a release is the tagged commit of the upstream repo (a module
# version is a tag), taken from the bare mirror; this avoids the checksum
# database, which a module download outside a module needs.
ensure_bare "$lib"

for v in $(awk -F'\t' 'NR>1 {print $2}' "$LIB_DIR/versions.tsv" | sort -u); do
  commit="$(git --git-dir="$BARE" rev-parse "refs/tags/$v^{commit}")" || die "no tag $v in the $lib mirror"
  dir="$AILAYER_SCRATCH/api-src/$lib/$v"
  mkdir -p "$dir"
  say "checking out tag $v (commit $commit) into $dir"
  GIT_INDEX_FILE="$dir.index" git --git-dir="$BARE" --work-tree="$dir" checkout -q -f --detach "$commit"
  out="$LIB_DIR/api-$v.tsv"
  say "walking $dir"
  "$AILAYER_SCRATCH/bin/apimap" -dir "$dir" -module "${MODULE}" >"$out"
  say "wrote $out ($(($(wc -l <"$out") - 1)) symbols)"
done
