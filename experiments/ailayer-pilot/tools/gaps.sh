#!/usr/bin/env bash
# gaps.sh <library>
#
# Joins the API map of the version Keyorix uses with reach-uses.tsv and
# targets.tsv into <library>/gaps.tsv, one row per exported function or method:
#
#   symbol         <pkg>.<Recv>.<Name> (or <pkg>.<Name>), as in reach-uses.tsv
#   keyorix_reach  test-only (exact or inferred use in a Keyorix _test.go file),
#                  non-test-file (a use in a non-_test.go file; check
#                  reach-linkage.txt: for kin-openapi that file is a test helper
#                  package linked into no binary), none; reach-overrides.tsv adds
#                  uses the AST walk cannot see (interface dispatch)
#   targets        ids from targets.tsv whose covers_regex matches the symbol
#   oracle_kinds   their oracle kinds
#   fuzz_class     plausible (parser/validator/decoder or takes bytes, string,
#                  stream, URL, HTTP request, map, any), unlikely (anything else)
#   priority       1 reachable, plausible, no target
#                  2 reachable, plausible, crash-only target
#                  3 reachable, plausible, stronger oracle already
#                  4 reachable, unlikely
#                  5 not reachable from Keyorix, plausible
#                  6 not reachable from Keyorix, unlikely
#
# Reach counts only exact and inferred uses; name-only candidates are not
# evidence of a call and are ignored here (see reach-uses.tsv).
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

lib="${1:-}"
[ -n "$lib" ] || die "usage: gaps.sh <kin-openapi|go-jose>"
lib_meta "$lib"
ver="$(awk -F'\t' '$1=="keyorix" {print $2}' "$LIB_DIR/versions.tsv")"
api="$LIB_DIR/api-$ver.tsv"
for f in "$api" "$LIB_DIR/reach-uses.tsv" "$LIB_DIR/reach-overrides.tsv" "$LIB_DIR/targets.tsv"; do
  [ -f "$f" ] || die "missing $f"
done
out="$LIB_DIR/gaps.tsv"
say "joining $api, reach-uses.tsv, targets.tsv"

awk -F'\t' -v OFS='\t' '
  FILENAME == ARGV[1] && FNR > 1 { # reach-uses: file line kind symbol resolution
    if ($5 == "exact" || $5 == "inferred") {
      if ($3 == "prod") reach[$4] = "non-test-file"; else if (!($4 in reach)) reach[$4] = "test-only"
    }
    next
  }
  FILENAME == ARGV[2] && FNR > 1 { # reach-overrides: symbol reach reason
    reach[$1] = $2
    next
  }
  FILENAME == ARGV[3] && FNR > 1 { # targets: id repo path entry kind regex rate
    nt++; tid[nt] = $1; tkind[nt] = $5; trx[nt] = $6
    next
  }
  FILENAME == ARGV[4] { # api: package file line receiver name signature consumes doc
    if (FNR == 1) { print "symbol", "keyorix_reach", "targets", "oracle_kinds", "fuzz_class", "priority", "consumes", "file", "line"; next }
    n = split($1, p, "/"); short = p[n]
    if (short ~ /^v[0-9]+$/) short = "jose" # root package of go-jose/v4 is named jose
    recv = $4; sub(/^\*/, "", recv); sub(/\[.*/, "", recv)
    sym = short "." (recv != "" ? recv "." : "") $5
    r = (sym in reach) ? reach[sym] : "none"
    ids = ""; kinds = ""; crashonly = 1
    for (i = 1; i <= nt; i++) if (sym ~ trx[i]) {
      ids = ids (ids == "" ? "" : ",") tid[i]
      kinds = kinds (kinds == "" ? "" : " | ") tid[i] ": " tkind[i]
      if (tkind[i] !~ /^crash only/) crashonly = 0
    }
    cls = "unlikely"
    if ($7 ~ /bytes|string|stream|URL|HTTP request|map|any value/ || $5 ~ /^(Load|Parse|Unmarshal|Decode|Validate|Visit|Find|Resolve|Convert|Serve|Verify|Decrypt|Encrypt|Open|Unseal|Compact|Indent)/ || $5 ~ /^Is(Matching)/) cls = "plausible"
    reached = (r != "none")
    if (reached && cls == "plausible") pr = (ids == "") ? 1 : (crashonly ? 2 : 3)
    else if (reached) pr = 4
    else pr = (cls == "plausible") ? 5 : 6
    print sym, r, (ids == "" ? "-" : ids), (kinds == "" ? "-" : kinds), cls, pr, $7, $2, $3
  }
' "$LIB_DIR/reach-uses.tsv" "$LIB_DIR/reach-overrides.tsv" "$LIB_DIR/targets.tsv" "$api" >"$out"
say "wrote $out ($(($(wc -l <"$out") - 1)) symbols)"
awk -F'\t' 'NR > 1 {c[$6]++} END {for (k = 1; k <= 6; k++) printf "priority %d: %d\n", k, c[k]}' "$out" | while read -r l; do say "$l"; done
