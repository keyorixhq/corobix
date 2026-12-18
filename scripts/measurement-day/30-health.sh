#!/usr/bin/env bash
# Step 4: `crbx-fz health` over a list of targets; used for ENG-1V (--callees, end to end on h02 h04 h08 h15 h19)
# and for re-measuring the AI-HARNESS-3/4 health numbers after the ENG-CLEAN fix. Run as mdrun.
# Usage: 30-health.sh LABEL LIST.tsv [--callees]
# LIST.tsv lines: TARGET_ID<TAB>SRC_DIR<TAB>HARNESS_PACKAGE_DIR(or -)<TAB>FUZZ_FUNC(or -)   ('#' lines ignored)
# Generated harnesses are untrusted code: this server is the isolated runner (no secrets, no keys, no agent forwarding).
source "$(dirname "$0")/env.sh"
md_record_self "$@"
: "${CRBX_FZ:?path to crbx-fz}"
label="${1:?label}"; list="${2:?list}"; shift 2
out="$MD_RES/health-$label"; mkdir -p "$out"
cpus="$(physical_cpus 4)"
while IFS=$'\t' read -r target src harness fn; do
  case "${target:-#}" in \#*) continue;; esac
  args=(health --target "$target" --time "${TIME:-10s}" --max "${MAXCOPIES:-20}" --jobs 2 --metrics --json "$@")
  [ "${harness:--}" != "-" ] && args+=(--harness "$harness")
  [ "${fn:--}" != "-" ] && args+=(--fuzz-func "$fn")
  log "health[$label]: $target"
  /usr/bin/time -v -o "$out/$target.time" taskset -c "$cpus" "$CRBX_FZ" "${args[@]}" "$src" \
    > "$out/$target.json" 2> "$out/$target.err" || echo "$target rc=$?" >> "$out/failed.txt"
done < "$list"
{ echo -e "target\tmutants\tkilled\tsurvived\tnot_built\tinconclusive\tcontrol"
  for f in "$out"/*.json; do jq -r '[.target,.mutants,.killed,.survived,.not_built,.inconclusive,.control]|@tsv' "$f" 2>/dev/null; done
} | tee "$out/summary.tsv"
