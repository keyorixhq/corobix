#!/usr/bin/env bash
# run-matrix.sh <budget-seconds> [candidate ...]
# 3 seeds x 2 engines x N candidates, strictly sequential, offline, unattended.
# Order is interleaved (seed, candidate, engine) so slow drift of the machine hits both
# engines alike. Results: $PILOT_HOME/results/<matrix-id>/<cand>__<engine>__s<seed>.json,
# summary at the end.
#   MATRIX_ID   result directory name (default: matrix-<UTC timestamp>)
#   SEEDS       space separated seeds (default "1 2 3")
#   ENGINES     default "native gosentry"; engine=gosentry needs GOSENTRY_GO
#   MATRIX_RECORD  0 turns host telemetry off (default on when crbx-fz is found: CRBX_FZ or PATH);
#               one folder per run in $OUT_DIR/telemetry/<cand>__<engine>__s<seed>/ (host.jsonl every
#               REC_INTERVAL, default 5s); price from MD_PRICE_PER_HOUR or scripts/measurement-day/prices.tsv
#               (MD_HOST_ID names the row)
# A run that fails mechanically is logged and the matrix continues; the exit status is
# non-zero if any run failed to produce a JSON.
set -euo pipefail
LOG_TAG=matrix
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"

[ "$#" -ge 1 ] || die "usage: run-matrix.sh <budget-seconds> [candidate ...]"
budget="$1"
shift
cands=("$@")
[ "${#cands[@]}" -gt 0 ] || mapfile -t cands < <(list_candidates)
read -r -a seeds <<<"${SEEDS:-1 2 3}"
read -r -a engines <<<"${ENGINES:-native gosentry}"
for e in "${engines[@]}"; do
	if [ "$e" = gosentry ] && [ -z "${GOSENTRY_GO:-}" ]; then die "ENGINES includes gosentry but GOSENTRY_GO is not set"; fi
done

export OUT_DIR="$PILOT_HOME/results/${MATRIX_ID:-matrix-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUT_DIR"
total=$((${#seeds[@]} * ${#cands[@]} * ${#engines[@]}))
log "matrix: ${#cands[@]} candidate(s) x ${#engines[@]} engine(s) x ${#seeds[@]} seed(s) = $total runs, budget ${budget}s each, results in $OUT_DIR"
log "worst case wall time: about $((total * (budget + GRACE_SECONDS) / 60)) minutes plus warm-up per run"

telemetry_init
mkdir -p "$OUT_DIR/telemetry"
n=0
failed=0
for seed in "${seeds[@]}"; do
	for cand in "${cands[@]}"; do
		for engine in "${engines[@]}"; do
			n=$((n + 1))
			log "[$n/$total] $cand $engine seed=$seed"
			telemetry_prefix "$OUT_DIR/telemetry/${cand}__${engine}__s${seed}"
			if ! ${TEL_CMD[@]+"${TEL_CMD[@]}"} "$HERE/rediscover.sh" "$cand" "$engine" "$seed" "$budget" >>"$OUT_DIR/matrix.log" 2>&1; then
				log "[$n/$total] rediscover.sh FAILED for $cand $engine seed=$seed (see $OUT_DIR/matrix.log)"
				failed=$((failed + 1))
			elif [ ! -f "$OUT_DIR/${cand}__${engine}__s${seed}.json" ]; then
				log "[$n/$total] no JSON written for $cand $engine seed=$seed"
				failed=$((failed + 1))
			fi
		done
	done
done
log "matrix finished: $((total - failed))/$total runs produced a result"
python3 -I "$HERE/summarize.py" "$OUT_DIR" | tee "$OUT_DIR/summary.txt"
[ "$failed" -eq 0 ]
