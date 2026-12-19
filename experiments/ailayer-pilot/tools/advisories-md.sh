#!/usr/bin/env bash
# advisories-md.sh <library>
#
# Builds <library>/advisories.md from pins.tsv (kept rows, from advisories.sh)
# and classes.tsv (hand-written defect class, fuzz reachability, oracle needed).
# Only ids, dates, module path, versions, commit hashes and symbol names are
# copied; no advisory text, reproducers or diffs.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

lib="${1:-}"
[ -n "$lib" ] || die "usage: advisories-md.sh <kin-openapi|go-jose>"
lib_meta "$lib"
pins="$LIB_DIR/pins.tsv"
classes="$LIB_DIR/classes.tsv"
for f in "$pins" "$classes"; do
  [ -f "$f" ] || die "missing $f"
done
out="$LIB_DIR/advisories.md"
say "building $out from pins.tsv and classes.tsv"

{
  echo "# $lib: retro-discovery pins and defect classes"
  echo
  echo "Module: \`$MODULE\`. Kept: advisories published after $CUTOFF (Go vulnerability database \`published\` date; the fix-commit"
  echo "date is also after the cutoff for every row). Vulnerable commit = parent of the earliest fix commit; vulnerable release = the"
  echo "latest tag reachable from it. Recipe: \`pin.sh $lib <advisory-id>\` checks the vulnerable commit out into a scratch directory"
  echo "and verifies it; \`tools/pin-all.sh $lib\` does it for every row and writes \`pin-verification.tsv\` (\`git rev-parse HEAD\` per advisory)."
  echo "Severity is not available (the GitHub advisory API is not reachable from the session; the Go database has no severity)."
  echo
  echo "| advisory | GHSA | published | vulnerable commit | vulnerable release | fix commit(s) | first tag with fix | vulnerable function |"
  echo "|---|---|---|---|---|---|---|---|"
  awk -F'\t' -v OFS='\t' 'NR==FNR { if (FNR>1) { p[$1]=$2 }; next } FNR>1 && $16 ~ /^kept/ { print $2, $3, substr($5,1,10), $11, $12, $9, $13, p[$2] }' "$classes" "$pins" |
    awk -F'\t' '{ n = split($6, f, ","); fc = ""; for (i = 1; i <= n; i++) fc = fc (i > 1 ? "<br>" : "") "`" f[i] "`"; printf "| %s | %s | %s | `%s` | %s | %s | %s | `%s` |\n", $1, $2, $3, $4, $5, fc, $7, $8 }'
  echo
  echo "## Defect class and oracle"
  echo
  echo "Classified from the advisory title, the Go-database symbol list and the fix location, not from reading the fix diffs."
  echo
  echo "| advisory | defect class | reachable by a Go fuzz target? | oracle needed |"
  echo "|---|---|---|---|"
  awk -F'\t' 'NR>1 { printf "| %s | %s | %s | %s |\n", $1, $3, $4, $5 }' "$classes"
} >"$out"
say "wrote $out"
