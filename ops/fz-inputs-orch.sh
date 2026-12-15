#!/usr/bin/env bash
# fz-inputs-orch.sh — replay the open crasher inputs (index/inputs.json) on current main, orchestrated from fz-orch, EXECUTED on fz-runner.
# Same split as fz-progress-orch.sh: fz-orch holds the token and never runs dependency code; the runner runs the inputs against the
# main trees runner-keeper keeps, and holds no credentials.
#   1. clone fuzz-corpus main, list the open rows (fz.py replay-inputs --list)
#   2. ship the inputs (base64) and scripts/crasher-replay.sh to the runner, replay each one there against main
#   3. attach inputs new since last run (fz attach-siblings, rows only), then apply the verdicts (fz.py replay-inputs --results): only index/inputs.json and index/crashers.json change, records never
#   4. open a PR with that file and send ntfy: ALERT (an input of a closed record fails) loud, NEW (no record) medium, else quiet
# Exit: 0 clean, 1 the run itself failed, 2 at least one ALERT.
# shellcheck disable=SC2016
set -uo pipefail

FI_REPO=${FI_REPO:-keyorixhq/fuzz-corpus}
FI_RUNNER=${FI_RUNNER:-fz-runner}
FI_WORK=${FI_WORK:-$HOME/inputs}
FI_TIMEOUT=${FI_TIMEOUT:-240m}   # 2026-12-14: 25 inputs, 9 of them server/http (3 slow runs each), 90m ended at input 21 (exit 124)
FI_GIT=${FI_GIT:-git}; FI_GH=${FI_GH:-gh}; FI_SSH=${FI_SSH:-ssh}
FI_NTFY_FILE=${FI_NTFY_FILE:-$HOME/.config/crasher-pull/ntfy-url}
FI_TOOLS=${FI_TOOLS:-$HOME/corobix-private}
FI_PUSH=${FI_PUSH:-1}
FI_REPLAY=${FI_REPLAY:-$FI_TOOLS/scripts/crasher-replay.sh}   # same checkout as the registry code (corobix-private)
FI_MAIN_keyorix=${FI_MAIN_keyorix:-/home/bench/fu/wt-main}
FI_MAIN_dashdiag=${FI_MAIN_dashdiag:-/home/bench/fu/wt-dd-main}
FI_PG_DSN_FILE=${FI_PG_DSN_FILE:-/home/bench/.fu_su_dsn}
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=yes)

day=$(date -u +%F); W=$FI_WORK/$day
log() { echo "[$(date -u +%FT%TZ)] fz-inputs-orch: $*"; }
run_r() { "$FI_SSH" "${SSH_OPTS[@]}" "$FI_RUNNER" "$@"; }
notify() { # <priority> <tags> <text>
  local url; url=$(cat "$FI_NTFY_FILE" 2>/dev/null) || return 0
  [ -n "$url" ] && curl -s -m 15 -H "Title: fz-inputs" -H "Priority: $1" -H "Tags: $2" -d "$3" "$url" >/dev/null 2>&1 || true
}
die() { log "$*"; notify 4 warning "fz-inputs $day FAILED: $*"; exit 1; }
fz() { FZ_ROOT=$W/corpus/registry FZ_REPO=$W/corpus FZ_NO_OPEN_PRS=1 python3 "$FI_TOOLS/registry/fz.py" "$@"; }

rm -rf "$W"; mkdir -p "$W" || exit 1
"$FI_GIT" clone -q --depth 1 "https://github.com/$FI_REPO.git" "$W/corpus" || die "cannot clone $FI_REPO"
"$FI_GIT" -C "$FI_TOOLS" pull -q --ff-only || log "warning: could not update $FI_TOOLS, using what is checked out"
# inputs that appeared since the last run get their row first (never a record), so they are replayed in this same run
fz attach-siblings --apply > "$W/attach.txt" || die "attach-siblings failed"
log "attach: $(tail -n1 "$W/attach.txt")"
fz replay-inputs --list > "$W/targets.tsv" || die "cannot list the open inputs"
n=$(grep -c . "$W/targets.tsv"); log "$n open input(s) to replay"
if [ "$n" -eq 0 ]; then
  "$FI_GIT" -C "$W/corpus" status --porcelain | grep -q . || { log "nothing to replay"; exit 0; }
fi

mkdir -p "$W/ship"; : > "$W/ship/items.txt"
while IFS=$'\t' read -r project fn h rel; do
  [ -f "$W/corpus/$rel" ] || continue
  printf '%s %s %s %s\n' "$project" "$fn" "$h" "$(base64 < "$W/corpus/$rel" | tr -d '\n')" >> "$W/ship/items.txt"
done < "$W/targets.tsv"
cp "$FI_REPLAY" "$W/ship/replay.sh" || die "no crasher-replay.sh at $FI_REPLAY"
cp "$(dirname "$FI_REPLAY")/pick-fuzz-target.sh" "$W/ship/pick-fuzz-target.sh" 2>/dev/null || log "no pick-fuzz-target.sh: the first matching file is used"
cat > "$W/ship/loop.sh" <<LOOP
set -u
export CR_PG_DSN_FILE=$FI_PG_DSN_FILE
d=\$(cd "\$(dirname "\$0")" && pwd)
while read -r project fn h b64; do
  case "\$project" in keyorix) main=$FI_MAIN_keyorix ;; dashdiag) main=$FI_MAIN_dashdiag ;; *) continue ;; esac
  f=\$(mktemp); printf '%s' "\$b64" | base64 -d > "\$f"
  printf '%s %s\t' "\$fn" "\$h"
  bash "\$d/replay.sh" "\$main" "\$fn" "\$f" </dev/null || echo "ERROR 0/0 - 0 -"
  rm -f "\$f"
done < "\$d/items.txt"
LOOP
tar -C "$W/ship" -czf - . | run_r 'rm -rf "$HOME/fz-inputs" && mkdir -p "$HOME/fz-inputs" && tar xzf - -C "$HOME/fz-inputs"' || die "inputs did not reach the runner"
log "replaying on $FI_RUNNER (timeout $FI_TIMEOUT)"
run_r ". /etc/profile.d/fz-egress.sh; . /etc/profile.d/fz-tmpdir.sh; timeout $FI_TIMEOUT bash \$HOME/fz-inputs/loop.sh" </dev/null > "$W/results.txt" 2> "$W/run.err"
rc=$?; log "runner exit $rc"
[ "$rc" -le 1 ] || die "the replay run was cut short (exit $rc)"
main_ref=$("$FI_GIT" ls-remote "https://github.com/keyorixhq/keyorix.git" refs/heads/main 2>/dev/null | cut -c1-9)
fz replay-inputs --results "$W/results.txt" --main "${main_ref:-unknown}" --apply > "$W/apply.txt"; arc=$?
cat "$W/apply.txt"
[ "$FI_PUSH" = 1 ] || { log "FI_PUSH=0: nothing pushed"; exit "$arc"; }
changed=$("$FI_GIT" -C "$W/corpus" status --porcelain | grep -vE 'registry/index/(inputs|crashers).json' | grep -c . || true)
[ "$changed" -eq 0 ] || die "unexpected changes beyond index/inputs.json and index/crashers.json ($changed)"
"$FI_GIT" -C "$W/corpus" status --porcelain | grep -qE 'index/(inputs|crashers).json' || { log "no change"; notify 2 white_check_mark "fz-inputs $day: $n inputs replayed, no change"; exit "$arc"; }
br="inputs-$day"
( cd "$W/corpus" && "$FI_GIT" checkout -q -b "$br" && "$FI_GIT" add registry/index/inputs.json registry/index/crashers.json \
  && "$FI_GIT" -c core.hooksPath=/dev/null commit -q -m "fz-inputs $day: replay verdicts for $n open input(s)" && "$FI_GIT" push -q origin "$br" ) || die "cannot push $br"
body=$(printf 'Replay of the open crasher inputs on current main (fz-runner). Only index/inputs.json and index/crashers.json changed; no record was edited.\n\nNew inputs (attach):\n```\n%s\n```\nReplay:\n```\n%s\n```\n' "$(tail -n 25 "$W/attach.txt")" "$(head -n 60 "$W/apply.txt")")
url=$("$FI_GH" pr create -R "$FI_REPO" --base main --head "$br" --title "fz-inputs $day: replay verdicts for $n open input(s)" --body "$body") || die "cannot open the PR"
if grep -q '^ALERT' "$W/apply.txt"; then notify 5 rotating_light "fz-inputs $day: an input of a CLOSED record fails on main -> $url"
elif grep -q '^NEW' "$W/apply.txt"; then notify 3 warning "fz-inputs $day: an input with no record fails on main -> $url"
else notify 2 white_check_mark "fz-inputs $day: $n replayed -> $url"; fi
log "PR $url"; exit "$arc"
