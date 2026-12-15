#!/usr/bin/env bash
# fz-progress-orch.sh — weekly third-party progression, orchestrated from fz-orch, EXECUTED on fz-runner.
# The progression probes run `go test` against fresh third-party versions: untrusted code, so it never
# runs on the host that holds credentials (it used to run as root on pve01).
#   1. clone fuzz-corpus main (fz-orch has the token; the runner never does)
#   2. ship the tree WITHOUT .git to the runner and run registry/fz-progress-weekly.sh there
#   3. fetch back only registry/findings; a record is accepted only if nothing but progression.last changed
#   4. open a PR with the accepted updates (review and merge stay with the owner) and send one ntfy line
# Exit: 0 clean, 1 probe errors or an incomplete run, 2 a record that had dates.fixed regressed.
# SC2015: "A && B || C" below is "if A and B fail, report", intended.
# shellcheck disable=SC2015,SC2016 # SC2016: the single-quoted strings are scripts for the REMOTE shell
set -uo pipefail

FP_REPO=${FP_REPO:-keyorixhq/fuzz-corpus}
FP_RUNNER=${FP_RUNNER:-fz-runner}
FP_WORK=${FP_WORK:-$HOME/progress}
FP_TIMEOUT=${FP_TIMEOUT:-4h}
FP_GIT=${FP_GIT:-git}
FP_GH=${FP_GH:-gh}
FP_SSH=${FP_SSH:-ssh}
FP_NTFY_FILE=${FP_NTFY_FILE:-$HOME/.config/crasher-pull/ntfy-url}
FP_TOOLS=${FP_TOOLS:-$HOME/corobix-private}   # checkout that holds registry/ and harnesses/ (tool code)
FP_ALERT_STATE=${FP_ALERT_STATE:-$FP_WORK/alerts.state.tsv}   # dedupe state, registry/fz_alerts.py
FP_ALERT_LOG=${FP_ALERT_LOG:-$FP_WORK/alerts.log.tsv}         # decision log, counted by ops/alert-volume.py
FP_PUSH=${FP_PUSH:-1}      # 0 = do everything except pushing and opening the PR
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=yes)

day=$(date -u +%F)
W=$FP_WORK/$day
log() { echo "[$(date -u +%FT%TZ)] fz-progress-orch: $*"; }
run_r() { "$FP_SSH" "${SSH_OPTS[@]}" "$FP_RUNNER" "$@"; }
# notify <class> <text>: at most one identical alert per class and target per 24 h (registry/fz_alerts.py, the same rule as
# ops/fz-unverified-orch.sh); the text is compared with the day removed; exit 3 = suppressed, anything else (a broken state
# file, a missing python) = send. class: failed (the run itself failed) | summary (the weekly result line).
notify() {
  local url; url=$(cat "$FP_NTFY_FILE" 2>/dev/null) || return 0
  mkdir -p "$FP_WORK" 2>/dev/null
  printf '%s' "${2//$day/DAY}" | python3 "$FP_TOOLS/registry/fz_alerts.py" "$FP_ALERT_STATE" "fz-progress:$1" fz-progress "$1" --log "$FP_ALERT_LOG" 2>/dev/null
  [ $? -eq 3 ] && return 0
  [ -n "$url" ] && curl -s -m 15 -H "Title: fz-progress" -d "$2" "$url" >/dev/null 2>&1 || true
}
die() { log "$*"; notify failed "fz-progress $day FAILED: $*"; exit 1; }

rm -rf "$W"; mkdir -p "$W/out" || exit 1
"$FP_GIT" clone -q --depth 1 "https://github.com/$FP_REPO.git" "$W/corpus" || die "cannot clone $FP_REPO"
head=$("$FP_GIT" -C "$W/corpus" rev-parse --short HEAD)
# the tool code lives in corobix-private; the snapshot gets it from there (data stays from the corpus)
"$FP_GIT" -C "$FP_TOOLS" pull -q --ff-only || log "warning: could not update $FP_TOOLS, using what is checked out"
"$(dirname "${BASH_SOURCE[0]}")/overlay-tools.sh" "$FP_TOOLS" "$W/corpus" || die "cannot place the tools in the snapshot"
log "corpus at $head; shipping the snapshot to $FP_RUNNER"

tar -C "$W/corpus" --exclude=.git -czf - . \
  | run_r 'rm -rf "$HOME/fz-progress" && mkdir -p "$HOME/fz-progress/snap" "$HOME/fz-progress/logs" "$HOME/fz-progress/proj" && tar xzf - -C "$HOME/fz-progress/snap"' \
  || die "snapshot did not reach the runner"

log "running the progression on the runner (timeout $FP_TIMEOUT)"
run_r ". /etc/profile.d/fz-egress.sh; . /etc/profile.d/fz-tmpdir.sh; export FZ_SNAP=\$HOME/fz-progress/snap FZ_LOGS=\$HOME/fz-progress/logs FZ_PROJ=\$HOME/fz-progress/proj; timeout $FP_TIMEOUT bash \$FZ_SNAP/registry/fz-progress-weekly.sh" </dev/null > "$W/run.log" 2>&1
rc=$?
log "runner exit $rc"
[ "$rc" -le 2 ] || log "exit $rc means the run itself was cut short (timeout or crash) — results below are partial"

run_r 'tar -C "$HOME/fz-progress/snap/registry" -czf - findings' </dev/null | tar xzf - -C "$W/out" 2>/dev/null || die "cannot fetch the findings back"
run_r 'cat "$HOME"/fz-progress/logs/summary-*.txt 2>/dev/null' </dev/null | tr -cd '[:print:]\n' | tr -d '@' > "$W/summary.txt"
sum=$(tail -n 1 "$W/summary.txt"); [ -n "$sum" ] || sum="fz-progress $day: no summary (run exit $rc)"

# accept a record only if the sole difference is progression.last (the runner ran untrusted code: its output is data)
python3 - "$W/corpus/registry/findings" "$W/out/findings" > "$W/changed.txt" <<'PY' || die "guard failed"
import glob, json, os, sys
base, out = sys.argv[1:3]
for rf in sorted(glob.glob(os.path.join(out, "KFZ-*.json"))):
    name = os.path.basename(rf); bf = os.path.join(base, name)
    if not os.path.exists(bf): continue
    try: r, b = json.load(open(rf)), json.load(open(bf))
    except Exception: print("REJECT %s (not valid JSON)" % name, file=sys.stderr); continue
    strip = lambda d: {k: ({kk: vv for kk, vv in v.items() if kk != "last"} if k == "progression" and isinstance(v, dict) else v) for k, v in d.items()}
    if strip(r) != strip(b): print("REJECT %s (more than progression.last changed)" % name, file=sys.stderr); continue
    if r == b: continue
    with open(bf, "w") as f: json.dump(r, f, indent=2, ensure_ascii=False); f.write("\n")
    print(name)
PY
n=$(grep -c . "$W/changed.txt")
log "$n record(s) with new results"
if [ "$n" -eq 0 ] || [ "$FP_PUSH" != 1 ]; then notify summary "$sum (no changes to commit)"; [ "$rc" -eq 0 ] && exit 0 || exit "$rc"; fi

br="progress-$day"
( cd "$W/corpus" \
  && "$FP_GIT" checkout -q -b "$br" \
  && "$FP_GIT" add registry/findings \
  && "$FP_GIT" -c core.hooksPath=/dev/null commit -q -m "fz-progress $day: $n record(s) updated" \
  && "$FP_GIT" push -q origin "$br" ) || die "cannot push $br"
body=$(printf 'Weekly progression run on fz-runner (corpus at %s). Only `progression.last` changed in each record.\n\n```\n%s\n```\n' "$head" "$(head -n 60 "$W/summary.txt")")
url=$("$FP_GH" pr create -R "$FP_REPO" --base main --head "$br" --title "fz-progress $day: $n record(s) updated" --body "$body") || die "cannot open the PR"
notify summary "$sum -> $url"
log "PR $url"
[ "$rc" -eq 0 ] && exit 0 || exit "$rc"
