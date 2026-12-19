#!/usr/bin/env bash
# advisories.sh <library>   (library: kin-openapi | go-jose)
#
# Regenerates <library>/advisories-all.tsv (every advisory the Go vulnerability
# database lists for the module, with a keep/drop verdict) and <library>/pins.tsv
# (the kept rows only: published after the cutoff, 2026-06-30 by default).
#
# Source: the Go vulnerability database (https://vuln.go.dev), which carries the
# GHSA and CVE aliases, publish date, affected/fixed versions, fix commit and
# vulnerable symbols. Only ids, dates, versions, hashes and symbol names are
# written; advisory text is never copied. Fix-commit dates and the commit just
# before each fix come from a bare mirror of the upstream repo.
#
# Needs: curl, jq, git, network access to vuln.go.dev and github.com.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

lib="${1:-}"
[ -n "$lib" ] || die "usage: advisories.sh <kin-openapi|go-jose>"
lib_meta "$lib"
ensure_bare "$lib"

DB="https://vuln.go.dev"
OSV_DIR="$AILAYER_SCRATCH/osv"
mkdir -p "$OSV_DIR"

say "fetching module index $DB/index/modules.json"
curl -fsS -m 120 "$DB/index/modules.json" -o "$AILAYER_SCRATCH/modules.json"

ids="$(jq -r --arg m "$MODULE" '.[] | select(.path==$m) | .vulns[].id' "$AILAYER_SCRATCH/modules.json")"
[ -n "$ids" ] || die "no advisories listed for $MODULE"
say "$MODULE: $(printf '%s\n' "$ids" | wc -l | tr -d ' ') advisories listed"

all="$LIB_DIR/advisories-all.tsv"
pins="$LIB_DIR/pins.tsv"
hdr=$'library\tgo_id\tghsa\tcve\tgo_published\twithdrawn\tintroduced\tfixed\tfix_commit\tfix_commit_date\tvulnerable_commit\tvulnerable_release\tfirst_tag_with_fix\tvulnerable_symbols\tseverity\tverdict'
rows="$AILAYER_SCRATCH/$lib-rows.tsv"
: >"$rows"

for id in $ids; do
  f="$OSV_DIR/$id.json"
  curl -fsS -m 60 "$DB/ID/$id.json" -o "$f" || { say "skip $id: fetch failed"; continue; }

  published="$(jq -r '.published' "$f")"
  withdrawn="$(jq -r '.withdrawn // "no"' "$f")"
  ghsa="$(jq -r '[.aliases[]? | select(startswith("GHSA-"))] | join(",")' "$f")"
  cve="$(jq -r '[.aliases[]? | select(startswith("CVE-"))] | join(",")' "$f")"
  introduced="$(jq -r --arg m "$MODULE" '[.affected[] | select(.package.name==$m) | .ranges[]?.events[]? | select(has("introduced")) | .introduced] | join(",")' "$f")"
  fixed="$(jq -r --arg m "$MODULE" '[.affected[] | select(.package.name==$m) | .ranges[]?.events[]? | select(has("fixed")) | .fixed] | join(",")' "$f")"
  symbols="$(jq -r --arg m "$MODULE" '[.affected[] | select(.package.name==$m) | .ecosystem_specific.imports[]? | ((.path | ltrimstr($m + "/")) | if . == $m then "." else . end) + ":" + ((.symbols // []) | join(","))] | join(";")' "$f")"
  fixc="$(jq -r '[.references[]? | select(.type=="FIX") | .url | capture("/commit/(?<h>[0-9a-f]{40})").h] | unique | join(",")' "$f")"

  fix_date="" vuln_commit="" vuln_rel="" first_tag=""
  # An advisory can list several fix commits. The vulnerable commit is the
  # parent of the earliest one (before any part of the fix); the first release
  # with the fix is the first tag that contains the latest one (all of it).
  first_fix=""
  if [ -n "$fixc" ]; then
    # shellcheck disable=SC2086
    sorted="$(git --git-dir="$BARE" rev-list --no-walk=sorted ${fixc//,/ } 2>/dev/null || true)"
    first_fix="$(printf '%s\n' "$sorted" | tail -1)"
    last_fix="$(printf '%s\n' "$sorted" | head -1)"
  fi
  if [ -n "$first_fix" ]; then
    fix_date="$(git --git-dir="$BARE" log -1 --format=%cI "$first_fix")"
    vuln_commit="$(git --git-dir="$BARE" rev-parse "$first_fix^1")"
    vuln_rel="$(git --git-dir="$BARE" describe --tags --abbrev=0 --match 'v*' "$vuln_commit" 2>/dev/null || true)"
    first_tag="$(git --git-dir="$BARE" tag --contains "$last_fix" --sort=v:refname --list 'v*' | head -1)"
  else
    say "note $id: no resolvable fix commit in the upstream mirror (fix_commit='$fixc')"
  fi

  verdict="kept"
  if [ "$withdrawn" != "no" ]; then
    verdict="dropped:withdrawn"
  elif [[ ! "${published:0:10}" > "$CUTOFF" ]]; then
    verdict="dropped:published<=$CUTOFF"
  elif [ -z "$first_fix" ] || [ -z "$vuln_commit" ]; then
    verdict="dropped:no-fix-commit"
  elif [[ ! "${fix_date:0:10}" > "$CUTOFF" ]]; then
    verdict="kept-check:fix-commit-date<=$CUTOFF"
  fi

  printf '%s\n' "$lib	$id	$ghsa	$cve	$published	$withdrawn	$introduced	$fixed	$fixc	$fix_date	$vuln_commit	$vuln_rel	$first_tag	$symbols	unavailable	$verdict" >>"$rows"
done

{ printf '%s\n' "$hdr"; sort -t$'\t' -k5,5 "$rows"; } >"$all"
say "wrote $all"
{ printf '%s\n' "$hdr"; awk -F'\t' '$16 ~ /^kept/' <(sort -t$'\t' -k5,5 "$rows"); } >"$pins"
say "wrote $pins ($(($(wc -l <"$pins") - 1)) kept of $(($(wc -l <"$all") - 1)))"
