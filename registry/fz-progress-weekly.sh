#!/usr/bin/env bash
# Weekly third-party progression run. Runs from a snapshot of this repo (not a git checkout);
# see RUNBOOK-scheduling.md. Writes progression.last into the snapshot's findings and a summary file.
# Exit: 2 = a record that already has dates.fixed regressed, 1 = a probe errored, 0 = clean.
#
# First-party replay scripts (script probes under crashers/) need Keyorix worktrees that only
# exist on the Mac, so they are skipped here; every other active record with a progression runs.
set -u
SNAP="${FZ_SNAP:-/root/fz-progress/snap}"
LOGS="${FZ_LOGS:-/root/fz-progress/logs}"
export HOME="${HOME:-/root}"   # systemd system services have no HOME; go needs it for the module cache
export FZ_PROJ="${FZ_PROJ:-/root/fz-progress/proj}"
export PATH="/usr/local/go/bin:/usr/local/bin:$PATH"
export GOTOOLCHAIN=local GOMAXPROCS="${GOMAXPROCS:-2}"
mkdir -p "$LOGS"; cd "$SNAP" || exit 1
day="$(date -u +%F)"; out="$LOGS/summary-$day.txt"; : > "$out"

ids="$(python3 - <<'PY'
import glob, json
for f in sorted(glob.glob("registry/findings/KFZ-*.json")):
    r = json.load(open(f)); p = r.get("progression")
    if r.get("disposition") == "active" and p and not (p.get("kind") == "script" and p.get("script", "").startswith("crashers/")):
        print(r["id"])
PY
)"
n=0; regress=0; errs=0
for id in $ids; do
  n=$((n+1))
  line="$(timeout 1800 python3 -u registry/fz.py progress --id "$id" --apply --max-age-days "${FZ_MAX_AGE_DAYS:-7}" 2>&1)"; rc=$?
  if echo "$line" | grep -Eq 'result=error|control=error|latest_result=not run'; then
    # one retry after a pause: module-proxy and build hiccups are transient; a real failure repeats
    sleep 60
    line="$(timeout 1800 python3 -u registry/fz.py progress --id "$id" --apply --max-age-days 0 2>&1)"; rc=$?
  fi
  echo "$line" | grep -v '^mode:' >> "$out"
  [ $rc -eq 2 ] && regress=$((regress+1))
  { [ $rc -ne 0 ] && [ $rc -ne 2 ]; } && errs=$((errs+1))
  echo "$line" | grep -q 'latest_result=error' && errs=$((errs+1))
  echo "$line" | grep -q 'control=error' && errs=$((errs+1))
  echo "$line" | grep -q 'latest_result=not run' && errs=$((errs+1))
done
sum="fz-progress $day: $n records, $regress regression(s), $errs error(s)"
echo "$sum" | tee -a "$out"
# One-line weekly heartbeat (also proves the notification path is alive).
if [ -n "${NTFY_TOPIC:-}" ]; then curl -fsS -m 15 -H "Title: fz-progress" -d "$sum" "$NTFY_TOPIC" >/dev/null 2>&1 || true; fi
[ $regress -gt 0 ] && exit 2
[ $errs -gt 0 ] && exit 1
exit 0
