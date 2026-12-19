#!/usr/bin/env bash
# reach.sh <library> <keyorix-checkout>
#
# Reachability of <library> from Keyorix, two ways:
#   1. <library>/reach-uses.tsv: every use of an exported symbol in a tracked
#      Go file that imports the library (AST walk, see tools/gotools/reach),
#      split into prod (non-_test.go) and test. Uses are matched against the
#      API map of the version Keyorix uses (versions.tsv, role keyorix).
#   2. <library>/reach-linkage.txt: whether any package of the library is linked
#      into a shipped binary (go list -deps of every main package), and which
#      packages import it, for each Go module of the checkout (root, cli,
#      operator). `go list` loads package metadata only; no test is run.
#
# <keyorix-checkout> is a read-only clone of keyorixhq/keyorix.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

lib="${1:-}"
kx="${2:-}"
[ -n "$lib" ] && [ -d "$kx/.git" ] || die "usage: reach.sh <kin-openapi|go-jose> <keyorix-checkout>"
kx="$(cd "$kx" && pwd)"
lib_meta "$lib"
ver="$(awk -F'\t' '$1=="keyorix" {print $2}' "$LIB_DIR/versions.tsv")"
api="$LIB_DIR/api-$ver.tsv"
[ -f "$api" ] || die "missing $api (run apimap.sh $lib first)"
sha="$(git -C "$kx" rev-parse HEAD)"
say "keyorix checkout $kx at $sha; library $MODULE $ver"

say "building tools/gotools/reach"
mkdir -p "$AILAYER_SCRATCH/bin"
(cd "$TOOLS_DIR/gotools" && go build -o "$AILAYER_SCRATCH/bin/reach" ./reach)

say "scanning tracked Go files for imports of $MODULE"
git -C "$kx" ls-files '*.go' | "$AILAYER_SCRATCH/bin/reach" -root "$kx" -module "$MODULE" -api "$api" >"$LIB_DIR/reach-uses.tsv"
say "wrote $LIB_DIR/reach-uses.tsv ($(($(wc -l <"$LIB_DIR/reach-uses.tsv") - 1)) symbol uses)"

out="$LIB_DIR/reach-linkage.txt"
{
  echo "keyorix commit: $sha"
  echo "library: $MODULE (keyorix version column: $ver)"
} >"$out"

# linkage <module dir relative to checkout> <package patterns...>
linkage() {
  local dir="$1"; shift
  local mains deps tdeps imps
  say "go list in $dir ($*)"
  mains="$(GOWORK=off go list -C "$kx/$dir" -e -f '{{if eq .Name "main"}}{{.ImportPath}}{{end}}' "$@" 2>>"$AILAYER_SCRATCH/golist.err" || true)"
  [ -n "$mains" ] || say "WARNING: no main package found in $dir; if unexpected see $AILAYER_SCRATCH/golist.err"
  echo "" >>"$out"
  echo "== module dir '$dir' ==" >>"$out"
  echo "main packages: $(printf '%s\n' "$mains" | grep -c . || true)" >>"$out"
  if [ -n "$mains" ]; then
    # shellcheck disable=SC2086
    deps="$(GOWORK=off go list -C "$kx/$dir" -e -deps -f '{{.ImportPath}}' $mains 2>>"$AILAYER_SCRATCH/golist.err" | grep -E "^${MODULE}(/|\$)" || true)"
  else
    deps=""
  fi
  echo "library packages linked into main packages (non-test build): $(printf '%s\n' "$deps" | grep -c . || true)" >>"$out"
  if [ -n "$deps" ]; then printf '  %s\n' $deps >>"$out"; fi
  tdeps="$(GOWORK=off go list -C "$kx/$dir" -e -deps -test -f '{{.ImportPath}}' "$@" 2>>"$AILAYER_SCRATCH/golist.err" | sed 's/ \[.*//' | grep -E "^${MODULE}(/|\$)" | sort -u || true)"
  echo "library packages needed by tests of the module: $(printf '%s\n' "$tdeps" | grep -c . || true)" >>"$out"
  if [ -n "$tdeps" ]; then printf '  %s\n' $tdeps >>"$out"; fi
  imps="$(GOWORK=off go list -C "$kx/$dir" -e -f '{{.ImportPath}}: {{join .Imports " "}}' "$@" 2>>"$AILAYER_SCRATCH/golist.err" | grep -E " ${MODULE}(/|\$)| [^ ]*${MODULE}/" | cut -d: -f1 || true)"
  echo "non-test packages that import the library directly: $(printf '%s\n' "$imps" | grep -c . || true)" >>"$out"
  if [ -n "$imps" ]; then printf '  %s\n' $imps >>"$out"; fi
}

linkage . ./...
linkage cli ./...
linkage operator ./...
say "wrote $out"
