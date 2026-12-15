#!/usr/bin/env bash
# fz-unverified-orch.sh — triage the reproducers that a fuzz rig quarantined as "unverified" (they failed once during
# live fuzzing and replayed clean). Orchestrated from fz-orch, EXECUTED on fz-runner, same split as fz-inputs-orch.sh.
#   1. for each rig in ops/deploy/fz/unverified.conf, list FINDINGS_DIR/<fn>/unverified-<ts>/ over ssh (read only) and pull the
#      small input files (base64); skip the ones already triaged (state file); then pick at most FU_MAX of them FAIRLY: round
#      robin over the fuzz functions (oldest quarantine first inside a function, at most FU_PER_FN per function and run), so a
#      function with dozens of entries, or one that always ends ERROR, cannot starve the others
#   2. ship them to the runner: build the test binary of the target package once, then replay each input UV_RUNS times
#      with UV_PAR copies at once (CPU load is what exposes timing-dependent failures); a package that uses the shared
#      Postgres (see pg=1 in loop.sh) is replayed one copy at a time, because parallel copies reset each other's project
#   3. verdict per input: REPRODUCES (failed at least once) | NOT-REPRODUCED (0 failures in all runs) | ERROR (did not run)
#   4. ntfy: a line starts with "fya:" only when a person has to do something, everything else is a plain status line.
#      REPRODUCES -> "fya:" priority 4 (function, k of n replays, signature, where the input is);
#      an input in ERROR 3 runs in a row -> "fya:" priority 3 (nothing checks it, the cause is ours);
#      the run itself failing -> "fya:" priority 4; nothing reproduced -> one plain line, priority 1;
#      coverage: a plain line (priority 2) only when the SAME functions were missed two days running (registry/fz_pipecov.py),
#      and "fya:" when open entries are older than its limit; a day that reached fewer functions than exist is normal (FU_MAX)
# Nothing is written to the registry or to any repo; the state file is the only side effect.
# Exit: 0 done, 1 the run itself failed, 2 at least one REPRODUCES.
# shellcheck disable=SC2016
set -uo pipefail

FU_RUNNER=${FU_RUNNER:-fz-runner}
FU_WORK=${FU_WORK:-$HOME/unverified}
FU_TOOLS=${FU_TOOLS:-$HOME/corobix-private}
FU_CONF=${FU_CONF:-$FU_TOOLS/ops/deploy/fz/unverified.conf}
FU_STATE=${FU_STATE:-$FU_WORK/state.tsv}
FU_ALERT_STATE=${FU_ALERT_STATE:-$FU_WORK/alerts.state.tsv}   # dedupe state, registry/fz_alerts.py
FU_ALERT_LOG=${FU_ALERT_LOG:-$FU_WORK/alerts.log.tsv}         # decision log, counted by ops/alert-volume.py
FU_NTFY_FILE=${FU_NTFY_FILE:-$HOME/.config/crasher-pull/ntfy-url}
FU_RUNS=${FU_RUNS:-12}          # replays per input
FU_PAR=${FU_PAR:-6}             # concurrent replays (load)
FU_MAX=${FU_MAX:-40}            # inputs per run; the rest wait for the next run
FU_PER_FN=${FU_PER_FN:-3}       # at most this many inputs of one fuzz function per run (round robin over functions)
FU_ROTATE=${FU_ROTATE:-$((10#$(date -u +%j)))}   # which function the round robin starts with: moves by one per day, so with more functions than FU_MAX every one is reached
FU_WT_KEYORIX=${FU_WT_KEYORIX:-/home/bench/fu/wt-main}        # checkouts on the runner in which the target test packages are found
FU_WT_DASHDIAG=${FU_WT_DASHDIAG:-/home/bench/fu/wt-dd-main}
FU_TIMEOUT=${FU_TIMEOUT:-150m}
FU_HEAVY_SECS=${FU_HEAVY_SECS:-20}   # a probe run slower than this marks the fuzz function heavy (its own setup is slow): fewer, longer replays
FU_PG_DSN_FILE=${FU_PG_DSN_FILE:-/home/bench/.fu_su_dsn}
FU_SSH=${FU_SSH:-ssh}
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=yes)
day=$(date -u +%F); W=$FU_WORK/$day
log() { echo "[$(date -u +%FT%TZ)] fz-unverified-orch: $*"; }
run_r() { "$FU_SSH" "${SSH_OPTS[@]}" "$FU_RUNNER" "$@"; }
# at most one identical alert per class and target per 24 h (registry/fz_alerts.py): the text is compared with the day removed;
# exit 3 = suppressed, anything else (also a broken state file or a missing python) = send
notify() { local url; url=$(cat "$FU_NTFY_FILE" 2>/dev/null) || return 0
  printf '%s' "${3//$day/DAY}" | python3 "$FU_TOOLS/registry/fz_alerts.py" "$FU_ALERT_STATE" "fz-unverified:$2" fz-unverified "$1" --log "$FU_ALERT_LOG" 2>/dev/null
  [ $? -eq 3 ] && return 0
  [ -n "$url" ] && curl -s -m 15 -H "Title: fz-unverified" -H "Priority: $1" -H "Tags: $2" -d "$3" "$url" >/dev/null 2>&1 || true; }
die() { log "$*"; notify 4 warning "fya: fz-unverified $day did not finish: $*"; exit 1; }

mkdir -p "$FU_WORK"; touch "$FU_STATE"; rm -rf "$W"; mkdir -p "$W/ship"; : > "$W/ship/items.txt"; : > "$W/cand.tsv"
nc=0
# conf: <rig ssh alias>  <project: keyorix|dashdiag>  <FINDINGS_DIR on the rig>
while read -r rig project fdir; do
  case "$rig" in ''|'#'*) continue ;; esac
  [[ "$fdir" =~ ^/[A-Za-z0-9_./-]+$ ]] || { log "bad findings dir in conf: $fdir"; continue; }
  listing=$("$FU_SSH" "${SSH_OPTS[@]}" "$rig" "cd '$fdir' 2>/dev/null && for d in */unverified-*; do [ -d \"\$d\" ] || continue; fn=\${d%%/*}; ts=\${d##*unverified-}; sig=\$(tr -d '\\n\\t' < \"\$d/signature.txt\" 2>/dev/null | cut -c1-100); for f in \"\$d\"/*; do b=\$(basename \"\$f\"); [ \"\$b\" = signature.txt ] && continue; [ -f \"\$f\" ] && [ \$(wc -c < \"\$f\") -le 65536 ] && printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"\$fn\" \"\$ts\" \"\${sig:--}\" \"\$b\" \"\$(base64 < \"\$f\" | tr -d '\\n')\"; done; done" 2>/dev/null) || { log "cannot list $rig:$fdir"; continue; }
  while IFS=$'\t' read -r fn ts sig b b64; do
    [ -n "$fn" ] || continue
    [[ "$fn" =~ ^Fuzz[A-Za-z0-9_]{0,80}$ ]] || continue
    key="$rig/$fn/$ts/$b"; grep -qxF "$key" "$FU_STATE" && continue
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$project" "$fn" "$ts" "$(printf '%s' "$sig" | tr ' ' '_')" "$key" "$b64" >> "$W/cand.tsv"
    nc=$((nc + 1))
  done <<< "$listing"
done < "$FU_CONF"
# fair pick: candidates oldest quarantine first (stable), then round r takes the r-th oldest of every function (project+function),
# starting at function number FU_ROTATE, until FU_MAX; no function gets more than FU_PER_FN rounds. fns.tsv: function, new inputs, taken.
LC_ALL=C sort -s -t $'\t' -k3,3 "$W/cand.tsv" > "$W/cand.sorted.tsv"
awk -F'\t' -v max="$FU_MAX" -v per="$FU_PER_FN" -v rot="$FU_ROTATE" -v fns="$W/fns.tsv" '
  { g = $1 " " $2; if (!(g in cnt)) order[++ng] = g; cnt[g]++; item[g, cnt[g]] = $1 " " $2 " " $3 " " $4 " " $5 " " $6 }
  END {
    for (r = 1; r <= per; r++)
      for (k = 0; k < ng; k++) { g = order[(rot + k) % ng + 1]; if (cnt[g] >= r && n < max) { print item[g, r]; n++; took[g]++ } }
    for (k = 1; k <= ng; k++) { g = order[k]; split(g, a, " "); print a[2] "\t" cnt[g] "\t" took[g] + 0 > fns }
  }' "$W/cand.sorted.tsv" > "$W/ship/items.txt"
n=$(grep -c . "$W/ship/items.txt")
nfn=$(grep -c . "$W/fns.tsv" 2>/dev/null); nfn=${nfn:-0}
nreach=$(awk -F'\t' '$3 > 0' "$W/fns.tsv" 2>/dev/null | grep -c .)
miss=$(awk -F'\t' '$3 == 0 {print $1}' "$W/fns.tsv" 2>/dev/null)
cover="reached $nreach of $nfn function(s) with new quarantined inputs"
if [ -n "$miss" ]; then
  nmiss=$(printf '%s\n' "$miss" | grep -c .)
  cover="$cover; not reached ($nmiss): $(printf '%s\n' "$miss" | head -8 | tr '\n' ' ')$([ "$nmiss" -gt 8 ] && echo "and $((nmiss - 8)) more")"
fi
log "$nc new unverified input(s), $n picked to triage ($FU_PER_FN per function at most): $cover"
[ "$n" -gt 0 ] || exit 0

cat > "$W/ship/loop.sh" <<LOOP
set -u
export CR_PG_DSN_FILE=$FU_PG_DSN_FILE
[ -r "\$CR_PG_DSN_FILE" ] && { KEYORIX_TEST_PG_DSN=\$(cat "\$CR_PG_DSN_FILE"); export KEYORIX_TEST_PG_DSN; }
export GOFLAGS='' GOTOOLCHAIN=local
d=\$(cd "\$(dirname "\$0")" && pwd); mkdir -p "\$d/bin"
while read -r project fn ts sig key b64; do
  case "\$project" in keyorix) wt=$FU_WT_KEYORIX ;; dashdiag) wt=$FU_WT_DASHDIAG ;; *) continue ;; esac
  # the same name can be a fuzz target in several packages (FuzzParse x3, one an empty stub): the helper skips stubs and uses the signature as a hint
  if [ -f "\$d/pick-fuzz-target.sh" ]; then t=\$(bash "\$d/pick-fuzz-target.sh" "\$wt" "\$fn" "\$sig" 2>>"\$d/pick.err")
  else t=\$(grep -rl --include='*_test.go' "^func \$fn(" "\$wt" 2>/dev/null | head -n1); fi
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
  # a package that uses the shared Postgres (the DSN exported above: it reads KEYORIX_TEST_PG_DSN / CR_PG_DSN itself or imports a
  # testutil helper that does) is replayed one copy at a time: parallel copies reset each other's project and end ERROR
  pg=0; grep -qsE 'KEYORIX_TEST_PG_DSN|CR_PG_DSN|testutil/(pgdsn|fuzzworld|pgcanary)"' "\$pd"/*.go && pg=1
  if [ -f "\$d/dt.\$fn" ]; then dt=\$(cat "\$d/dt.\$fn")
  else
    t0=\$(date +%s); ( cd "\$pd" && timeout 900 "\$bin" -test.v -test.run "^\$fn\\\$/^\$name\\\$" -test.count=1 >"\$out/0.log" 2>&1; echo \$? >"\$out/0.rc" )
    dt=\$(( \$(date +%s) - t0 )); echo "\$dt" > "\$d/dt.\$fn"; first_n=2
  fi
  if [ "\$dt" -gt $FU_HEAVY_SECS ]; then runs=3; par=3; tmo=\$(( dt * 3 + 60 )); fi
  [ "\$pg" = 1 ] && par=1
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
cp "$FU_TOOLS/scripts/pick-fuzz-target.sh" "$W/ship/pick-fuzz-target.sh" 2>/dev/null || log "no pick-fuzz-target.sh: the first matching file is used"
tar -C "$W/ship" -czf - . | run_r 'rm -rf "$HOME/fz-unverified" && mkdir -p "$HOME/fz-unverified" && tar xzf - -C "$HOME/fz-unverified"' || die "inputs did not reach the runner"
log "triaging $n input(s) on $FU_RUNNER ($FU_RUNS runs x $FU_PAR parallel per input, one at a time for Postgres packages, timeout $FU_TIMEOUT)"
run_r ". /etc/profile.d/fz-egress.sh; . /etc/profile.d/fz-tmpdir.sh; timeout $FU_TIMEOUT bash \$HOME/fz-unverified/loop.sh" </dev/null > "$W/results.tsv" 2> "$W/run.err"
rc=$?; log "runner exit $rc"
awk -F'\t' '$2 != "ERROR" {print $1}' "$W/results.tsv" >> "$FU_STATE"   # ERROR (did not run) is retried next time; kept even when the run was cut short, so finished inputs are not redone
# an input that is ERROR run after run is a problem of ours (build, environment), not noise: count the streak and say so at 3
ERRS="$FU_STATE.err"; touch "$ERRS"
# (the first file is told apart by name, not by FNR==NR: with an empty streak file FNR==NR is also true for the second file,
# so the streak never started and the "3 runs in a row" message below could never fire)
awk -F'\t' -v OFS='\t' -v f="$ERRS" 'FILENAME==f {c[$1]=$2; next} $2=="ERROR" {print $1, c[$1]+1}' "$ERRS" "$W/results.tsv" > "$ERRS.new"
awk -F'\t' -v OFS='\t' -v f="$W/results.tsv" 'FILENAME==f {seen[$1]=1; next} !($1 in seen)' "$W/results.tsv" "$ERRS" >> "$ERRS.new"   # inputs this run did not reach keep their streak
mv "$ERRS.new" "$ERRS"
stuck=$(awk -F'\t' '$2>=3 {print $1}' "$ERRS")
if [ -n "$stuck" ]; then
  sn=$(printf '%s\n' "$stuck" | grep -c .); sl=""
  while IFS= read -r k; do   # function and, when today's run saw it, the reason (last column of results.tsv)
    why=$(awk -F'\t' -v k="$k" '$1 == k {print $5; exit}' "$W/results.tsv" 2>/dev/null)
    sl="$sl$(printf '%s' "$k" | cut -d/ -f2)${why:+ ($why)}; "
  done < <(printf '%s\n' "$stuck" | head -3)
  [ "$sn" -le 3 ] || sl="${sl}and $((sn - 3)) more; "
  notify 3 warning "fya: fz-unverified $day: $sn input(s) could not be replayed 3 runs in a row, so nothing checks them: ${sl%; }. The cause is on our side (build, environment, timeout); details in $W/results.tsv."
fi
[ "$rc" -le 1 ] || die "the triage run was cut short (exit $rc): $(wc -l < "$W/results.tsv" | tr -d ' ')/$n inputs finished, the rest wait for the next run"
rep=$(awk -F'\t' '$2=="REPRODUCES"' "$W/results.tsv" | grep -c .); nrep=$(awk -F'\t' '$2=="NOT-REPRODUCED"' "$W/results.tsv" | grep -c .)
err=$(awk -F'\t' '$2!="REPRODUCES" && $2!="NOT-REPRODUCED"' "$W/results.tsv" | grep -c .)
cat "$W/results.tsv"
# coverage (plain line, no action): only when the same functions were missed two days running; a stale entry is an action
pc=$(python3 "$FU_TOOLS/registry/fz_pipecov.py" "$FU_WORK" "$day" 2>/dev/null || true)
cw=$(printf '%s\n' "$pc" | grep '^WARN coverage: reached share' | sed 's/^WARN coverage: //')
cs=$(printf '%s\n' "$pc" | grep '^WARN coverage: [0-9]* open entries' | sed 's/^WARN coverage: //')
[ -z "$cw" ] || notify 2 information_source "fz-unverified $day: coverage gap, not urgent: $cw. The start moves one function per day; if the same names stay on the list, raise FU_MAX."
[ -z "$cs" ] || notify 3 warning "fya: fz-unverified $day: $cs, so they are not being replayed. Look at why (results.tsv, ERROR streak)."
if [ "$rep" -gt 0 ]; then
  list=$(awk -F'\t' '$2=="REPRODUCES" { split($1, k, "/"); split($3, r, "/"); s = ($4 == "" || $4 == "-") ? "" : " (" $4 ")"
      printf "%s failed %s of %s replays under load%s, input quarantined %s on %s\n", k[2], r[1], r[2], s, k[3], k[1] }' "$W/results.tsv" | head -5 | paste -sd '|' - | sed 's/|/; /g')
  [ "$rep" -le 5 ] || list="$list; and $((rep - 5)) more"
  notify 4 warning "fya: fz-unverified $day: $list. A failure that shows up only under load is real, not noise. Next: triage it ($nrep other input(s) did not reproduce, $err not run)."; exit 2
fi
notify 1 white_check_mark "fz-unverified $day: ok. $n input(s) replayed $FU_RUNS times each under load, none reproduced$([ "$err" -gt 0 ] && echo "; $err not run")."
exit 0
