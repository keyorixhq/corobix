#!/usr/bin/env bash
# Step 5: timing-leak measurement (dudect-style). Needs the tool from SESSION TIMING-MEASURE-1 (not built when this was written).
# Run it in the quiet window: before PD2, nothing else running. Run as mdrun, pinned to one real core (the tool pins its own
# workers if it says so in docs/fuzzing/timing-measurement.md; the command below is the placeholder to replace with that doc's command).
# Usage: TIMING_CMD='<command from docs/fuzzing/timing-measurement.md>' 40-timing.sh
source "$(dirname "$0")/env.sh"
md_record_self "$@"
: "${TIMING_CMD:?set TIMING_CMD to the measurement command from docs/fuzzing/timing-measurement.md (TIMING-MEASURE-1)}"
out="$MD_RES/timing"; mkdir -p "$out"
if pgrep -u mdrun -f 'go test|crbx-fz' >/dev/null; then echo "other measurement running; timing needs a quiet machine"; exit 2; fi
log "timing: start (load before: $(cut -d' ' -f1-3 /proc/loadavg))"
export TIMING_CHECK=1 TIMING_OUT="$out"
taskset -c "$(physical_cpus 1 7)" bash -c "$TIMING_CMD" > "$out/run.log" 2>&1 || echo "rc=$?" >> "$out/run.log"
log "timing: done (load after: $(cut -d' ' -f1-3 /proc/loadavg)); results in $out; null control must be clean, positive control must be red, else the day's timing numbers do not count"
