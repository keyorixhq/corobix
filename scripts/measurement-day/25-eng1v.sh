#!/usr/bin/env bash
# Step 4a: ENG-1V. `crbx-fz health --callees` end to end on the AI-written harnesses of AI-HARNESS-3 that are thin
# wrappers (h02, h04, h08, h15, h19): without --callees no changed copy can be made for them.
# Builds a throwaway copy of each library at the version the harnesses were written against, places the harness
# package inside it (aiharness3/<lib>/<dir>), and runs health --callees. Generated code is UNTRUSTED: it is only
# compiled and run on this isolated server (no secrets, no keys); logs may hold crash inputs, keep them out of reports.
# Run as mdrun after the engine and the corobix-private checkout exist (SRC_CRBX = /srv/md/src/crbx).
source "$(dirname "$0")/env.sh"
md_record_self "$@"
: "${CRBX_FZ:?path to crbx-fz}"
H3="${H3:-$MD_ROOT/src/crbx/experiments/ai-harness-3/harnesses}"
out="$MD_RES/${OUT_NAME:-eng1v}"; work="$MD_ROOT/eng1v"; mkdir -p "$out" "$work"
cpus="$(physical_cpus 4)"

# lib dir under harnesses/, go module, version the harnesses were written against (ai-harness-3/ai-harness-4 READMEs)
declare -A MOD=( [pkcs7]=github.com/digitorus/pkcs7 [jwt-v5]=github.com/golang-jwt/jwt/v5 [go-toml-v2]=github.com/pelletier/go-toml/v2 [go-toml-v2-internal]=github.com/pelletier/go-toml/v2 )
declare -A VER=( [pkcs7]=a476de3098e4 [jwt-v5]=v5.4.0 [go-toml-v2]=v2.4.3 [go-toml-v2-internal]=v2.4.3 )

fetch_lib() { # lib -> $work/lib/<lib> (writable copy of the module at the pinned version)
  local lib="$1" tmp="$work/fetch-$1"
  [ -d "$work/lib/$lib" ] && return 0
  rm -rf "$tmp"; mkdir -p "$tmp" "$work/lib"
  ( cd "$tmp" && go mod init fetch >/dev/null 2>&1 && GOFLAGS=-mod=mod go get "${MOD[$lib]}@${VER[$lib]}" >/dev/null 2>&1 \
      && dir="$(go list -m -f '{{.Dir}}' "${MOD[$lib]}")" && cp -R "$dir" "$work/lib/$lib" && chmod -R u+w "$work/lib/$lib" ) \
    || { log "eng1v: could not fetch $lib"; return 1; }
}

# harness dir | lib | health target id | what it wraps
while IFS='|' read -r dir lib target; do
  [ -z "$dir" ] && continue
  # ONLY='h02|h04' runs just the matching harness dirs (re-measure after a harness change)
  if [ -n "${ONLY:-}" ] && ! [[ "$dir" =~ $ONLY ]]; then continue; fi
  fetch_lib "$lib" || continue
  copy="$work/run-$dir"; rm -rf "$copy"; cp -R "$work/lib/$lib" "$copy"
  mkdir -p "$copy/aiharness3/$lib"; cp -R "$H3/$lib/$dir" "$copy/aiharness3/$lib/$dir"
  log "eng1v: $dir -> $target"
  ( cd "$copy" && GOFLAGS=-mod=mod taskset -c "$cpus" "$CRBX_FZ" check --seeds . ) > "$out/$dir.check.log" 2>&1 || log "eng1v: $dir check failed (see log)"
  /usr/bin/time -v -o "$out/$dir.time" taskset -c "$cpus" env GOFLAGS=-mod=mod "$CRBX_FZ" health --target "$target" \
      --harness "aiharness3/$lib/$dir" --callees --time "${TIME:-5s}" --max "${MAXCOPIES:-20}" --jobs 2 --metrics --json "$copy" \
      > "$out/$dir.json" 2> "$out/$dir.err" || echo "$dir rc=$?" >> "$out/failed.txt"
done <<'EOF'
h02_pkcs7_VerifyWithChainAtTime|pkcs7|pkcs7.PKCS7.VerifyWithChainAtTime
h04_jwt_Parser_Parse|jwt-v5|jwt.Parser.Parse
h08_request_ParseFromRequestWithClaims|jwt-v5|request.ParseFromRequestWithClaims
h15_testsuite_ValueToTaggedJSON|go-toml-v2-internal|testsuite.ValueToTaggedJSON
h19_jwt_MapClaims_GetAudience|jwt-v5|jwt.MapClaims.GetAudience
EOF
{ echo -e "harness\ttarget\tcontrol\tmutants\tkilled\tsurvived\tnot_built\tinconclusive\tcallees"
  for f in "$out"/h*.json; do jq -r '[input_filename, .target, .control, .mutants, .killed, .survived, .not_built, .inconclusive, .callees] | @tsv' "$f" 2>/dev/null; done
} | tee "$out/summary.tsv"
log "eng1v: done. A harness with mutants=0 even with --callees is a finding about the tool, not about the harness."
