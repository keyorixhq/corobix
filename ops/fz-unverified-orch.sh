#!/usr/bin/env bash
# fz-unverified-orch.sh — triage the reproducers that a fuzz rig quarantined as "unverified" (they failed once during
# live fuzzing and replayed clean). Orchestrated from fz-orch, EXECUTED on fz-runner, same split as fz-inputs-orch.sh.
#   1. for each rig in ops/deploy/fz/unverified.conf, list FINDINGS_DIR/<fn>/unverified-<ts>/ over ssh (read only) and pull the
#      small input files (base64); skip the ones already triaged (state file)
#   2. ship them to the runner: build the test binary of the target package once, then replay each input UV_RUNS times
#      with UV_PAR copies at once (CPU load is what exposes timing-dependent failures)
#   3. verdict per input: REPRODUCES (failed at least once) | NOT-REPRODUCED (0 failures in all runs) | ERROR (did not run)
#   4. one ntfy line: REPRODUCES -> priority 4 (a real, load-dependent failure), otherwise priority 1 (nothing to do)
# Nothing is written to the registry or to any repo; the state file is the only side effect.
# Exit: 0 done, 1 the run itself failed, 2 at least one REPRODUCES.
# shellcheck disable=SC2016
set -uo pipefail

FU_RUNNER=${FU_RUNNER:-fz-runner}
FU_WORK=${FU_WORK:-$HOME/unverified}
FU_TOOLS=${FU_TOOLS:-$HOME/corobix-private}
FU_CONF=${FU_CONF:-$FU_TOOLS/ops/deploy/fz/unverified.conf}
FU_STATE=${FU_STATE:-$FU_WORK/state.tsv}
FU_NTFY_FILE=${FU_NTFY_FILE:-$HOME/.config/crasher-pull/ntfy-url}
FU_RUNS=${FU_RUNS:-12}          # replays per input
FU_PAR=${FU_PAR:-6}             # concurrent replays (load)
FU_MAX=${FU_MAX:-40}            # inputs per run; the rest wait for the next run
FU_TIMEOUT=${FU_TIMEOUT:-150m}
FU_HEAVY_SECS=${FU_HEAVY_SECS:-20}   # a probe run slower than this marks the fuzz function heavy (its own setup is slow): fewer, longer replays
FU_PG_DSN_FILE=${FU_PG_DSN_FILE:-/home/bench/.fu_su_dsn}
FU_SSH=${FU_SSH:-ssh}
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=yes)
day=$(date -u +%F); W=$FU_WORK/$day
log() { echo "[$(date -u +%FT%TZ)] fz-unverified-orch: $*"; }
run_r() { "$FU_SSH" "${SSH_OPTS[@]}" "$FU_RUNNER" "$@"; }
notify() { local url; url=$(cat "$FU_NTFY_FILE" 2>/dev/null) || return 0
  [ -n "$url" ] && curl -s -m 15 -H "Title: fz-unverified" -H "Priority: $1" -H "Tags: $2" -d "$3" "$url" >/dev/null 2>&1 || true; }
die() { log "$*"; notify 4 warning "fz-unverified $day FAILED: $*"; exit 1; }

mkdir -p "$FU_WORK"; touch "$FU_STATE"; rm -rf "$W"; mkdir -p "$W/ship"; : > "$W/ship/items.txt"
n=0
# conf: <rig ssh alias>  <project: keyorix|dashdiag>  <FINDINGS_DIR on the rig>
while read -r rig project fdir; do
  case "$rig" in ''|'#'*) continue ;; esac
  [[ "$fdir" =~ ^/[A-Za-z0-9_./-]+$ ]] || { log "bad findings dir in conf: $fdir"; continue; }
  listing=$("$FU_SSH" "${SSH_OPTS[@]}" "$rig" "cd '$fdir' 2>/dev/null && for d in */unverified-*; do [ -d \"\$d\" ] || continue; fn=\${d%%/*}; ts=\${d##*unverified-}; sig=\$(tr -d '\\n\\t' < \"\$d/signature.txt\" 2>/dev/null | cut -c1-100); for f in \"\$d\"/*; do b=\$(basename \"\$f\"); [ \"\$b\" = signature.txt ] && continue; [ -f \"\$f\" ] && [ \$(wc -c < \"\$f\") -le 65536 ] && printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"\$fn\" \"\$ts\" \"\${sig:--}\" \"\$b\" \"\$(base64 < \"\$f\" | tr -d '\\n')\"; done; done" 2>/dev/null) || { log "cannot list $rig:$fdir"; continue; }
  while IFS=$'\t' read -r fn ts sig b b64; do
    [ -n "$fn" ] || continue
    [[ "$fn" =~ ^Fuzz[A-Za-z0-9_]{0,80}$ ]] || continue
    key="$rig/$fn/$ts/$b"; grep -qxF "$key" "$FU_STATE" && continue
    [ "$n" -lt "$FU_MAX" ] || continue
    printf '%s %s %s %s %s %s\n' "$project" "$fn" "$ts" "$(printf '%s' "$sig" | tr ' ' '_')" "$key" "$b64" >> "$W/ship/items.txt"
    n=$((n + 1))
  done <<< "$listing"
done < "$FU_CONF"
log "$n new unverified input(s) to triage"
[ "$n" -gt 0 ] || exit 0

cat > "$W/ship/loop.sh" <<LOOP
set -u
export CR_PG_DSN_FILE=$FU_PG_DSN_FILE
[ -r "\$CR_PG_DSN_FILE" ] && { KEYORIX_TEST_PG_DSN=\$(cat "\$CR_PG_DSN_FILE"); export KEYORIX_TEST_PG_DSN; }
export GOFLAGS='' GOTOOLCHAIN=local
d=\$(cd "\$(dirname "\$0")" && pwd); mkdir -p "\$d/bin"
while read -r project fn ts sig key b64; do
  case "\$project" in keyorix) wt=/home/bench/fu/wt-main ;; dashdiag) wt=/home/bench/fu/wt-dd-main ;; *) continue ;; esac
  t=\$(grep -rl --include='*_test.go' "^func \$fn(" "\$wt" 2>/dev/null | head -n1)
  [ -n "\$t" ] || { printf '%s\tNO_TARGET\t0/0\t%s\t-\n' "\$key" "\$sig"; continue; }
  pd=\$(dirname "\$t"); bin="\$d/bin/\$(printf '%s' "\$pd" | tr '/' '_').test"
  # a package inside a nested module (migrate/, ...) is not in the root go.work: build it with the workspace off
  m=\$pd; while [ "\$m" != "\$wt" ] && [ ! -f "\$m/go.mod" ]; do m=\$(dirname "\$m"); done; gw=""; [ "\$m" != "\$wt" ] && gw="GOWORK=off"
  [ -x "\$bin" ] || ( cd "\$pd" && env \$gw go test -c -o "\$bin" . ) >/dev/null 2>"\$d/build.err" || { printf '%s\tERROR\t0/0\t%s\tbuild failed\n' "\$key" "\$sig"; continue; }
  mkdir -p "\$pd/testdata/fuzz/\$fn"; name="uv_\$(printf '%s' "\$key" | sha256sum | cut -c1-12)"
  printf '%s' "\$b64" | base64 -d > "\$pd/testdata/fuzz/\$fn/\$name"
  out=\$(mktemp -d)
  # a heavy fuzz function spends minutes in its own setup before the input runs, so a fixed 120 s kill reads as ERROR; probe once, remember per function
  runs=$FU_RUNS; par=$FU_PAR; tmo=120; first_n=1
  if [ -f "\$d/dt.\$fn" ]; then dt=\$(cat "\$d/dt.\$fn")
  else
    t0=\$(date +%s); ( cd "\$pd" && timeout 900 "\$bin" -test.v -test.run "^\$fn\\\$/^\$name\\\$" -test.count=1 >"\$out/0.log" 2>&1; echo \$? >"\$out/0.rc" )
    dt=\$(( \$(date +%s) - t0 )); echo "\$dt" > "\$d/dt.\$fn"; first_n=2
  fi
  if [ "\$dt" -gt $FU_HEAVY_SECS ]; then runs=3; par=3; tmo=\$(( dt * 3 + 60 )); fi
  ( cd "\$pd" && seq \$first_n \$runs | xargs -P \$par -I{} sh -c "timeout \$tmo '\$bin' -test.v -test.run '^\$fn\\\$/^\$name\\\$' -test.count=1 >'\$out/{}.log' 2>&1; echo \\\$? >'\$out/{}.rc'" )
  rm -f "\$pd/testdata/fuzz/\$fn/\$name"
  f=0; e=0
  for r in "\$out"/*.rc; do rc=\$(cat "\$r"); l="\${r%.rc}.log"
    if [ "\$rc" = 0 ]; then grep -q -- "--- PASS: \$fn/\$name" "\$l" || e=\$((e + 1)); continue; fi   # exit 0 without that subtest passing = it did not run
    if grep -qE '^(--- FAIL|panic:|fatal error)' "\$l"; then f=\$((f + 1)); else e=\$((e + 1)); fi; done
  first=\$(grep -h -m1 -E '_test\\.go:[0-9]+:|^panic:' "\$out"/*.log 2>/dev/null | head -n1 | cut -c1-160 | tr '\\t' ' ')
  if [ "\$f" -gt 0 ]; then v=REPRODUCES; elif [ "\$e" -gt 0 ]; then v=ERROR; else v=NOT-REPRODUCED; fi
  if [ "\$v" = ERROR ]; then   # say why: exit codes of the runs (124 = killed by timeout) and the last non-noise line of the first bad log
    rcs=\$(cat "\$out"/*.rc 2>/dev/null | tr '\\n' ',' ); bad=\$(grep -L -- "--- PASS: \$fn/\$name" "\$out"/*.log 2>/dev/null | head -n1)
    first="rc=\${rcs%,} \$( [ -n "\$bad" ] && grep -v 'probably already live' "\$bad" | tail -n1 | cut -c1-100 | tr '\\t' ' ')"
  fi
  printf '%s\t%s\t%s/%s\t%s\t%s\n' "\$key" "\$v" "\$f" "\$(ls "\$out"/*.rc | wc -l | tr -d ' ')" "\$sig" "\${first:--}"
  rm -rf "\$out"
done < "\$d/items.txt"
LOOP
tar -C "$W/ship" -czf - . | run_r 'rm -rf "$HOME/fz-unverified" && mkdir -p "$HOME/fz-unverified" && tar xzf - -C "$HOME/fz-unverified"' || die "inputs did not reach the runner"
log "triaging on $FU_RUNNER ($FU_RUNS runs x $FU_PAR parallel per input, timeout $FU_TIMEOUT)"
run_r ". /etc/profile.d/fz-egress.sh; . /etc/profile.d/fz-tmpdir.sh; timeout $FU_TIMEOUT bash \$HOME/fz-unverified/loop.sh" </dev/null > "$W/results.tsv" 2> "$W/run.err"
rc=$?; log "runner exit $rc"
awk -F'\t' '$2 != "ERROR" {print $1}' "$W/results.tsv" >> "$FU_STATE"   # ERROR (did not run) is retried next time; kept even when the run was cut short, so finished inputs are not redone
# an input that is ERROR run after run is a problem of ours (build, environment), not noise: count the streak and say so at 3
ERRS="$FU_STATE.err"; touch "$ERRS"
awk -F'\t' -v OFS='\t' 'FNR==NR {c[$1]=$2; next} $2=="ERROR" {print $1, c[$1]+1}' "$ERRS" "$W/results.tsv" > "$ERRS.new"
awk -F'\t' -v OFS='\t' 'FNR==NR {seen[$1]=1; next} !($1 in seen)' "$W/results.tsv" "$ERRS" >> "$ERRS.new"   # inputs this run did not reach keep their streak
mv "$ERRS.new" "$ERRS"
stuck=$(awk -F'\t' '$2>=3 {print $1}' "$ERRS")
[ -z "$stuck" ] || notify 3 warning "fz-unverified $day: $(printf '%s\n' "$stuck" | grep -c .) input(s) ERROR in 3 runs in a row, needs a human (reason in the last column of results.tsv): $(printf '%s\n' "$stuck" | head -3 | tr '\n' ' ')"
[ "$rc" -le 1 ] || die "the triage run was cut short (exit $rc): $(wc -l < "$W/results.tsv" | tr -d ' ')/$n inputs finished, the rest wait for the next run"
rep=$(awk -F'\t' '$2=="REPRODUCES"' "$W/results.tsv" | grep -c .); nrep=$(awk -F'\t' '$2=="NOT-REPRODUCED"' "$W/results.tsv" | grep -c .)
err=$(awk -F'\t' '$2!="REPRODUCES" && $2!="NOT-REPRODUCED"' "$W/results.tsv" | grep -c .)
cat "$W/results.tsv"
if [ "$rep" -gt 0 ]; then
  list=$(awk -F'\t' '$2=="REPRODUCES" {print $1, $3, $6}' "$W/results.tsv" | head -8 | tr '\n' ';')
  notify 4 warning "fz-unverified $day: $rep input(s) REPRODUCE under load ($nrep did not, $err not run): $list"; exit 2
fi
notify 1 white_check_mark "fz-unverified $day: $n unverified input(s) replayed under load, none reproduced ($err not run)"
exit 0
