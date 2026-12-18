#!/usr/bin/env bash
# Step 3: ENG-3, scaling of `crbx-fz health --jobs N` with 2, 4 and 8 real cores. Run as mdrun.
# Needs: CRBX_FZ (built engine binary), SRC (keyorix checkout at a pinned commit), TARGET (target id from `crbx-fz discover`).
# Optional: TIME (default 5s per changed copy), MAXCOPIES (default 20), REPS (default 3), COPIES_LIST (default "2 4 8").
source "$(dirname "$0")/env.sh"
md_record_self "$@"
: "${CRBX_FZ:?path to crbx-fz}" "${SRC:?keyorix checkout}" "${TARGET:?target id}"
out="$MD_RES/eng3"; mkdir -p "$out"
# warm-up (not measured): fills the Go build cache so the first timed run is not a cold build
log "eng3: warm-up"
taskset -c "$(physical_cpus 4)" "$CRBX_FZ" health --target "$TARGET" --jobs 4 --max "${MAXCOPIES:-20}" --time "${TIME:-5s}" "$SRC" > "$out/warmup.json" 2> "$out/warmup.err" || true
for n in ${COPIES_LIST:-2 4 8 16}; do
  cpus="$(physical_cpus "$n")"
  for rep in $(seq 1 "${REPS:-3}"); do
    tag="jobs${n}-rep${rep}"
    log "eng3: $tag cpus=$cpus"
    # jobs = cores; parallel derived by the engine (jobs x parallel <= CPUs it sees; taskset limits what it sees)
    /usr/bin/time -v -o "$out/$tag.time" \
      taskset -c "$cpus" "$CRBX_FZ" health --target "$TARGET" --jobs "$n" --max "${MAXCOPIES:-20}" \
        --time "${TIME:-5s}" --metrics --json "$SRC" > "$out/$tag.json" 2> "$out/$tag.err" || true
    # reports must not depend on --jobs: hash the verdicts in report order (no timings)
    jq -c '[.results[] | {verdict, class, reach, survivor_class}] + [{k: .killed, s: .survived, nb: .not_built, u: .inconclusive}]' \
      "$out/$tag.json" 2>/dev/null | sha256sum | cut -d' ' -f1 > "$out/$tag.verdicts.sha"
  done
done
{
  echo -e "jobs\trep\twall_s\tmax_rss_kb\tverdicts_sha"
  for f in "$out"/jobs*-rep*.time; do
    t="$(basename "$f" .time)"
    wall="$(grep 'Elapsed' "$f" | sed 's/.*: //')"; rss="$(grep 'Maximum resident' "$f" | sed 's/.*: //')"
    echo -e "${t%%-*}\t${t##*-}\t$wall\t$rss\t$(cut -c1-12 "$out/$t.verdicts.sha")"
  done
} | tee "$out/summary.tsv"
log "eng3: done. Same verdicts_sha in every row = the jobs count does not change the verdicts."
