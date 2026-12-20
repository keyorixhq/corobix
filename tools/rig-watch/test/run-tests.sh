#!/usr/bin/env bash
# Unit tests for rig-watch.sh, rig-watch-ro.sh and pull.sh with PATH shims for every
# external command (systemctl, journalctl, psql, df, git, curl, ssh, ...). No network, no
# sudo, no real rig. Each test runs in its own temp dir and subshell.
#   test/run-tests.sh [test-name-substring]
# shellcheck disable=SC2154,SC2034,SC2030,SC2031,SC2317
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RWDIR="$(dirname "$HERE")"
RW="$RWDIR/rig-watch.sh"; RO="$RWDIR/rig-watch-ro.sh"; PULL="$RWDIR/pull.sh"
ORIG_PATH="$PATH"
BASE="$(mktemp -d)"; trap 'rm -rf "$BASE"' EXIT
RIG_WATCH_LIB=1 . "$RW"   # iso_epoch / epoch_iso helpers
T0="$(iso_epoch 2026-12-20T10:00:00Z)"
SHIMS="$BASE/shims"; mkdir -p "$SHIMS"

mkshim() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"$SHIMS/$1"; chmod +x "$SHIMS/$1"; }
mkshim systemctl 'u="${@: -1}"
case " $* " in
 *" is-active "*) [ -f "$FX/systemctl.broken" ] && exit 1; v=active; [ -f "$FX/active.$u" ] && v="$(cat "$FX/active.$u")"; echo "$v"; [ "$v" = active ];;
 *" show "*) [ -f "$FX/systemctl.broken" ] && exit 1; cat "$FX/nrestarts.$u" 2>/dev/null; exit 0;;
esac'
mkshim journalctl 'if [[ " $* " == *" -k "* ]]; then
  [ -f "$FX/kernel.err" ] && cat "$FX/kernel.err" >&2; cat "$FX/kernel" 2>/dev/null; exit "$(cat "$FX/kernel.rc" 2>/dev/null || echo 0)"
fi
[ -f "$FX/journal.rc" ] && { echo "Failed to open journal" >&2; exit "$(cat "$FX/journal.rc")"; }
while [ $# -gt 0 ]; do [ "$1" = -u ] && u="$2"; shift; done
cat "$FX/journal.$u" 2>/dev/null; exit 0'
mkshim psql 'if [ -f "$FX/psql.rc" ]; then cat "$FX/psql.err" >&2; exit "$(cat "$FX/psql.rc")"; fi; echo 1'
mkshim df 'p="${@: -1}"; f="$FX/df.$(echo "$p" | tr / _)"
if [ -f "$f" ]; then cat "$f"; else printf "Filesystem 1K-blocks Used Available Capacity Mounted on\n/dev/x 1000 100 900 10%% %s\n" "$p"; fi'
mkshim nproc 'echo 4'
mkshim timedatectl '[ -f "$FX/ntp.broken" ] && exit 1; if [ -f "$FX/ntp" ]; then cat "$FX/ntp"; else echo yes; fi'
mkshim git 'case " $* " in
 *" ls-remote "*) [ -f "$FX/git.rc" ] && exit "$(cat "$FX/git.rc")"; cat "$FX/git.remote";;
 *" rev-parse "*) cat "$FX/git.head";;
 *" log "*) cat "$FX/git.ct";;
esac'
mkshim curl 'cfg="$(cat)"; printf "%s | %s\n" "$cfg" "$*" >>"$W/curl.calls"; exit "$(cat "$FX/curl.rc" 2>/dev/null || echo 0)"'
mkshim pg_ctl 'echo "$*" >>"$W/pgctl.calls"'
mkshim ssh 'host="${@: -2:1}"; host="${host#*@}"; cmd="${@: -1}"
case "$host" in
  rig-down) echo "ssh: connect to host $host port 22: Connection timed out" >&2; exit 255;;
  *) FX="$W/fx_$host" SSH_ORIGINAL_COMMAND="$cmd" bash "$RO";;
esac'

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
jl() { printf '[%s] %s\n' "$(epoch_iso "$1")" "$2"; }

# fx_green <dir>: fixtures of a healthy rig (everything the checks read).
fx_green() {
  local d="$1" u=keyorix-fuzz.service
  mkdir -p "$d"
  jl $((T0 - 600)) "=== fuzzing FuzzOk (pkg/a) for 15m ===" >"$d/journal.$u"
  printf 'abc123\trefs/heads/main\n' >"$d/git.remote"; echo abc123 >"$d/git.head"; echo "$T0" >"$d/git.ct"
}
new_env() {
  W="$(mktemp -d "$BASE/t.XXXXXX")"; mkdir -p "$W/home" "$W/proc" "$W/repo"
  FX="$W/fx"; fx_green "$FX"
  printf 'MemAvailable:    8000000 kB\n' >"$W/proc/meminfo"; echo "0.50 0.40 0.30 1/200 99" >"$W/proc/loadavg"
  printf 'cpu 1 2 3\nbtime %s\n' $((T0 - 86400)) >"$W/proc/stat"; : >"$W/pg.log"
  export W FX HOME="$W/home" PATH="$SHIMS:$ORIG_PATH" RW_PROC="$W/proc" RW_NOW="$T0" RW_STATE_DIR="$W/state" RW_CONF=/dev/null
  export RW_UNITS=keyorix-fuzz.service RW_PG_PORT=59432 RW_PG_LOG="$W/pg.log" RW_GIT_DIR="$W/repo" RW_LABEL=testrig
  export NOTIFY_URL="https://ntfy.invalid/NTFYSECRET" HEARTBEAT_URL="https://hc.invalid/HBSECRET"
  unset RW_FUZZ_CONF FUZZ_CONF RW_SELFTEST RW_MODE
}
run_rw() { bash "$RW" "$@" >"$W/out" 2>"$W/err"; RC=$?; }
at() { export RW_NOW=$((T0 + $1)); }

FAILS=0
fail() { echo "    ASSERT: $*" >&2; [ -f "$W/out" ] && sed 's/^/      out| /' "$W/out" | head -n 12 >&2; exit 1; }
has() { grep -qF -- "$2" "$1" || fail "'$2' not in $1"; }
hasnt() { ! grep -qF -- "$2" "$1" || fail "'$2' unexpectedly in $1"; }
calls() { local n; n="$(grep -cF -- "$1" "$W/curl.calls" 2>/dev/null)"; echo "${n:-0}"; }
ncalls() { [ "$(calls "$1")" = "$2" ] || fail "expected $2 curl calls matching '$1', got $(calls "$1")"; }
nlines() { wc -l <"$1" | tr -d ' '; }
rc_is() { [ "$RC" = "$1" ] || fail "rc=$RC, want $1"; }
silent() { [ ! -s "$W/out" ] || fail "output not empty (silence must mean all fine)"; }

# ------------------------------------------------------------------ green baseline / silence
t_green_is_silent_and_pings_heartbeat() {
  run_rw; rc_is 0; silent; ncalls ntfy.invalid 0; ncalls hc.invalid 1
  run_rw -v; has "$W/out" "CHECK service OK"; has "$W/out" "CHECK clock OK"; has "$W/out" "SUMMARY checks="
}
# ------------------------------------------------------------------ 1 service
t_service_fail_inactive() {
  echo inactive >"$FX/active.keyorix-fuzz.service"; run_rw; rc_is 1
  has "$W/out" "CHECK service FAIL keyorix-fuzz.service=inactive"; ncalls hc.invalid 0; ncalls ntfy.invalid 1
}
t_service_restart_growth() {
  echo 0 >"$FX/nrestarts.keyorix-fuzz.service"; run_rw; rc_is 0
  at 300; echo 2 >"$FX/nrestarts.keyorix-fuzz.service"; run_rw; rc_is 0
  at 600; echo 10 >"$FX/nrestarts.keyorix-fuzz.service"; run_rw; rc_is 1; has "$W/out" "restarted 10 times in 1h"
}
t_service_unknown_when_unreadable() {
  : >"$FX/systemctl.broken"; run_rw; rc_is 2; has "$W/out" "CHECK service UNKNOWN"; ncalls hc.invalid 0
}
# ------------------------------------------------------------------ 2 progress
t_progress_fail_stale() {
  jl $((T0 - 4 * 3600)) "=== fuzzing FuzzOld (pkg/a) for 15m ===" >"$FX/journal.keyorix-fuzz.service"
  RW_SLICE_SECS=1800 RW_SLICE_HARD_SECS=0 run_rw; rc_is 1; has "$W/out" "CHECK progress FAIL"; has "$W/out" "FuzzOld"
}
t_progress_fail_hard_limit() {
  jl $((T0 - 5 * 3600)) "=== fuzzing FuzzLong (pkg/a) for 15m ===" >"$FX/journal.keyorix-fuzz.service"
  RW_PROGRESS_MULT=100 RW_SLICE_HARD_SECS=14400 run_rw; rc_is 1; has "$W/out" "hard limit 14400s"
}
t_progress_unknown_journal_unreadable() { echo 1 >"$FX/journal.rc"; run_rw; rc_is 2; has "$W/out" "CHECK progress UNKNOWN"; }
# ------------------------------------------------------------------ 3 fastexit
fast_exit_journal() { # n [exit-after-secs]
  local i; : >"$FX/journal.keyorix-fuzz.service"
  for ((i = 0; i < $1; i++)); do
    jl $((T0 - 1800 + i * 60)) "=== fuzzing FuzzPg$i (pkg/pg) for 15m ===" >>"$FX/journal.keyorix-fuzz.service"
    jl $((T0 - 1800 + i * 60 + ${2:-10})) "FuzzPg$i exited 1 with no reproducer — infra/timeout, logged not alerted" >>"$FX/journal.keyorix-fuzz.service"
  done
  jl $((T0 - 60)) "=== fuzzing FuzzLast (pkg/x) for 15m ===" >>"$FX/journal.keyorix-fuzz.service"
}
t_fastexit_fail_count_names_targets() {
  fast_exit_journal 8; run_rw; rc_is 1
  has "$W/out" "CHECK fastexit FAIL 8 of 9 slices"; has "$W/out" "FuzzPg0"; has "$W/out" "FuzzPg7"
}
t_fastexit_fail_percentage() {
  fast_exit_journal 3; RW_FASTEXIT_COUNT=50 RW_FASTEXIT_MIN_SLICES=4 run_rw; rc_is 1; has "$W/out" "CHECK fastexit FAIL 3 of 4"
}
t_fastexit_pass_slow_exits_and_few() {
  fast_exit_journal 8 120; run_rw; rc_is 0; silent        # exits after 120 s are not fast exits
  fast_exit_journal 2; run_rw; rc_is 0; silent            # 2 fast exits of 3 slices: below min-slices and count
}
# ------------------------------------------------------------------ 4 postgres
t_postgres_fail_select1() {
  echo 2 >"$FX/psql.rc"; echo "psql: error: server closed the connection" >"$FX/psql.err"
  run_rw; rc_is 1; has "$W/out" "CHECK postgres FAIL select 1 failed (rc=2): psql: error: server closed"
}
t_postgres_log_new_lines_only() {
  run_rw; rc_is 0; has "$W/state/cs.kv" PGLOG_OFF=0
  echo "2026-12-19 22:05:01 CET [41] FATAL:  could not open shared memory segment \"/PostgreSQL.1\": No such file" >>"$W/pg.log"
  run_rw; rc_is 1; has "$W/out" "1 new 'could not open shared memory segment'"
  run_rw; rc_is 0                                          # same bytes are not counted twice
}
t_postgres_fatal_burst() {
  run_rw; local i; for i in $(seq 1 12); do echo "FATAL:  password authentication failed for user \"fuzz\"" >>"$W/pg.log"; done
  run_rw; rc_is 1; has "$W/out" "12 new FATAL lines"
  for i in 1 2 3; do echo "FATAL:  x" >>"$W/pg.log"; done; run_rw; rc_is 0
}
t_postgres_log_rotation_rescans() {
  echo "padding padding padding padding" >"$W/pg.log"; run_rw
  echo "FATAL:  could not open shared memory segment (new file after rotation, longer than the old)" >"$W/pg.new"; mv "$W/pg.new" "$W/pg.log"
  run_rw; rc_is 1; has "$W/out" "shared memory"
}
t_postgres_unknown_log_unreadable() {
  run_rw; rm -f "$W/pg.log"; run_rw; rc_is 2; has "$W/out" "CHECK postgres UNKNOWN PG log unreadable"
}
t_postgres_skipped_when_not_configured() { unset RW_PG_PORT; echo 2 >"$FX/psql.rc"; run_rw -v; rc_is 0; hasnt "$W/out" "postgres"; }
t_postgres_autorestart_off_by_default() {
  echo 2 >"$FX/psql.rc"; echo down >"$FX/psql.err"
  RW_PG_DATA="$W/pgdata" run_rw; at 300; RW_PG_DATA="$W/pgdata" run_rw; at 600; RW_PG_DATA="$W/pgdata" run_rw
  [ ! -f "$W/pgctl.calls" ] || fail "pg_ctl called with autorestart off"
}
t_postgres_autorestart_two_failures_and_30min() {
  echo 2 >"$FX/psql.rc"; echo down >"$FX/psql.err"; export RW_PG_AUTORESTART=on RW_PG_DATA="$W/pgdata"
  run_rw; [ ! -f "$W/pgctl.calls" ] || fail "restart after ONE failure"
  at 300; run_rw; [ "$(nlines "$W/pgctl.calls")" = 1 ] || fail "no restart after two failures"; has "$W/pgctl.calls" "-D $W/pgdata restart"
  has "$W/out" "auto-restart via pg_ctl attempted"
  at 600; run_rw; at 900; run_rw; at 1200; run_rw
  [ "$(nlines "$W/pgctl.calls")" = 1 ] || fail "second restart inside 30 minutes"
  at 2400; run_rw; at 2700; run_rw; [ "$(nlines "$W/pgctl.calls")" = 2 ] || fail "no restart after 30 minutes"
}
# ------------------------------------------------------------------ 5 resources
t_resources_pass_values_shown_verbose() { run_rw -v; has "$W/out" "CHECK resources OK root 10%"; }
t_resources_fail_root_disk() { printf 'h\n/dev/x 1000 950 50 95%% /\n' >"$FX/df._"; run_rw; rc_is 1; has "$W/out" "root disk 95%"; }
t_resources_fail_cache_disk() {
  printf 'h\n/dev/y 1000 950 50 97%% /c\n' >"$FX/df._cache"; RW_DISK_CACHE_PATH=/cache run_rw; rc_is 1; has "$W/out" "fuzz-cache disk 97%"
}
t_resources_fail_shm() { printf 'h\ntmpfs 100 90 10 90%% /dev/shm\n' >"$FX/df._dev_shm"; run_rw; rc_is 1; has "$W/out" "/dev/shm 90%"; }
t_resources_fail_memory() { printf 'MemAvailable:    100000 kB\n' >"$W/proc/meminfo"; run_rw; rc_is 1; has "$W/out" "MemAvailable 97MB"; }
t_resources_fail_oom_and_pass_without() {
  run_rw; rc_is 0
  echo "Out of memory: Killed process 4242 (go) total-vm:1kB" >"$FX/kernel"; run_rw; rc_is 1; has "$W/out" "1 OOM kill(s) in last hour"
}
t_resources_unknown_kernel_log_unreadable() {
  echo "Hint: You are currently not seeing messages from other users and the system." >"$FX/kernel.err"
  run_rw; rc_is 2; has "$W/out" "CHECK resources UNKNOWN kernel log unreadable"; ncalls hc.invalid 0; ncalls ntfy.invalid 1
  has "$W/curl.calls" "UNKNOWN resources"
}
t_resources_fail_load() { echo "20.00 19.00 18.00 1/200 99" >"$W/proc/loadavg"; run_rw; rc_is 1; has "$W/out" "load15 18.00 on 4 cores"; }
# ------------------------------------------------------------------ 6 git
t_git_pass_and_behind_but_recent() {
  run_rw; rc_is 0
  printf 'newsha\trefs/heads/main\n' >"$FX/git.remote"; echo $((T0 - 3600)) >"$FX/git.ct"; run_rw; rc_is 0
}
t_git_fail_stale() { printf 'newsha\trefs/heads/main\n' >"$FX/git.remote"; echo $((T0 - 72 * 3600)) >"$FX/git.ct"; run_rw; rc_is 1; has "$W/out" "HEAD is 72h old"; }
t_git_fail_ls_remote() { echo 124 >"$FX/git.rc"; run_rw; rc_is 1; has "$W/out" "CHECK git FAIL ls-remote origin main failed"; }
# ------------------------------------------------------------------ 7 reboot canary
t_reboot_one_message_after_grace() {
  run_rw; rc_is 0; ncalls ntfy.invalid 0
  printf 'cpu 1\nbtime %s\n' $((T0 - 100)) >"$W/proc/stat"; echo inactive >"$FX/active.keyorix-fuzz.service"
  at 300; run_rw; has "$W/out" "CHECK service FAIL"; ncalls ntfy.invalid 0           # settling: failure not alerted yet
  at 700; run_rw; ncalls ntfy.invalid 1; has "$W/curl.calls" "host rebooted at"; has "$W/curl.calls" "services FAIL"; has "$W/curl.calls" "FAIL service"
  at 1000; run_rw; at 1300; run_rw; ncalls ntfy.invalid 1                              # exactly ONE
}
t_reboot_green_message() {
  run_rw; printf 'cpu 1\nbtime %s\n' $((T0 - 100)) >"$W/proc/stat"; at 400; run_rw; ncalls ntfy.invalid 0; at 800; run_rw; rc_is 0
  ncalls ntfy.invalid 1; has "$W/curl.calls" "services OK, PG OK, targets OK"; ncalls hc.invalid 3
}
t_reboot_unknown_boot_time() { rm -f "$W/proc/stat"; run_rw; rc_is 2; has "$W/out" "CHECK reboot UNKNOWN"; }
# ------------------------------------------------------------------ 8 selftest, 9 clock
t_selftest_default_off_and_daily_when_on() {
  run_rw; ncalls ntfy.invalid 0
  export RW_SELFTEST=on; run_rw; ncalls ntfy.invalid 1; has "$W/curl.calls" "alive:"
  at 3600; run_rw; ncalls ntfy.invalid 1; at 90000; run_rw; ncalls ntfy.invalid 2
}
t_clock_fail_and_unknown() {
  echo no >"$FX/ntp"; run_rw; rc_is 1; has "$W/out" "CHECK clock FAIL"
  rm -f "$FX/ntp"; : >"$FX/ntp.broken"; run_rw; rc_is 2; has "$W/out" "CHECK clock UNKNOWN"
}
# ------------------------------------------------------------------ alerting
t_alert_rate_limit_and_recovery_once() {
  echo inactive >"$FX/active.keyorix-fuzz.service"
  run_rw; at 300; run_rw; ncalls ntfy.invalid 1                                       # rate-limited
  at 3700; run_rw; ncalls ntfy.invalid 2                                              # interval passed: reminder
  rm "$FX/active.keyorix-fuzz.service"; at 4000; run_rw; ncalls ntfy.invalid 3; has "$W/curl.calls" "OK service: recovered"
  at 4300; run_rw; ncalls ntfy.invalid 3                                              # OK-after-FAIL sent once
}
t_alert_send_failure_retries() {
  echo inactive >"$FX/active.keyorix-fuzz.service"; echo 22 >"$FX/curl.rc"
  run_rw; has "$W/out" "WARN alert send failed"; rm "$FX/curl.rc"; at 300; run_rw; ncalls ntfy.invalid 2   # first failed, retried next run
}
t_notify_url_from_fuzz_conf() {
  unset NOTIFY_URL; printf 'MODULE_DIR=/x\nNOTIFY_URL="https://ntfy.invalid/FROMCONF"  # note\n' >"$W/fuzz.conf"
  echo inactive >"$FX/active.keyorix-fuzz.service"; RW_FUZZ_CONF="$W/fuzz.conf" run_rw; ncalls FROMCONF 1
}
t_dry_run_sends_and_writes_nothing() {
  echo inactive >"$FX/active.keyorix-fuzz.service"; run_rw -n; rc_is 1; has "$W/out" "DRYRUN notify"
  [ ! -e "$W/curl.calls" ] || fail "curl called in dry run"; [ ! -e "$W/state" ] || fail "state written in dry run"
  rm "$FX/active.keyorix-fuzz.service"; run_rw -n; has "$W/out" "DRYRUN heartbeat"; [ ! -e "$W/curl.calls" ] || fail "curl called"
}
# ------------------------------------------------------------------ heartbeat + secrets
t_heartbeat_only_when_all_green() {
  run_rw; ncalls hc.invalid 1; ncalls HBSECRET 1
  echo no >"$FX/ntp"; run_rw; ncalls hc.invalid 1                                      # red: not sent again
  rm "$FX/ntp"; run_rw; ncalls hc.invalid 2
}
t_secrets_never_in_output_logs_state() {
  export RW_PG_DSN="postgres://fuzz:DSNSECRET@127.0.0.1:59432/postgres"
  echo 2 >"$FX/psql.rc"; echo "connection to $RW_PG_DSN failed; also $NOTIFY_URL and $HEARTBEAT_URL" >"$FX/psql.err"
  run_rw -v; run_rw; at 400; rm "$FX/psql.rc"; run_rw -v; run_rw -n; echo inactive >"$FX/active.keyorix-fuzz.service"; run_rw -v
  ncalls ntfy.invalid 3                                                                # proves the URL really was used...
  local s; for s in NTFYSECRET HBSECRET DSNSECRET; do
    grep -rqF "$s" "$W/out" "$W/err" "$W/state" && fail "$s leaked into output/state/log"
  done
  has "$W/state/rig-watch.log" "alert sent"
  [ -n "$(find "$W/state" -type f)" ] || fail "no state files written"
}
t_regression_2026_12_19_pg_and_fast_exits() {
  run_rw; rc_is 0
  fast_exit_journal 8
  { echo "2026-12-19 22:03:30 CET [12] FATAL:  could not open shared memory segment \"/PostgreSQL.10\": No such file or directory"
    echo "2026-12-19 22:03:31 CET [13] FATAL:  could not open shared memory segment \"/PostgreSQL.11\": No such file or directory"; } >>"$W/pg.log"
  echo 2 >"$FX/psql.rc"; echo 'psql: error: connection to server failed: FATAL: could not open shared memory segment' >"$FX/psql.err"
  run_rw; rc_is 1
  has "$W/out" "CHECK fastexit FAIL"; has "$W/out" "CHECK postgres FAIL"; has "$W/out" "2 new 'could not open shared memory segment'"
  ncalls hc.invalid 1; ncalls ntfy.invalid 1                                           # one consolidated alert, no heartbeat
  has "$W/curl.calls" "FAIL fastexit"; has "$W/curl.calls" "FAIL postgres"; has "$W/curl.calls" "FuzzPg3"
}

t_conf_example_parses_and_is_loadable() {
  conf_pairs "$RWDIR/rig-watch.conf.example" >"$W/pairs"
  has "$W/pairs" "RW_UNITS=keyorix-fuzz.service"; has "$W/pairs" "RW_LABEL="; has "$W/pairs" "RW_FASTEXIT_COUNT=5"; hasnt "$W/pairs" "#"
  grep -q '^RW_LABEL=$' "$W/pairs" || fail "empty value with trailing comment not empty"
  RW_FUZZ_CONF='' run_rw -c "$RWDIR/rig-watch.conf.example" -v; has "$W/out" "CHECK reboot OK"
}
t_no_secret_values_in_repo_files() {
  ! grep -rEi 'https?://[^ ]*(ntfy|hc-ping|healthchecks)[^ ]*/[A-Za-z0-9_-]{8,}' "$RWDIR" --include='*' -l | grep -v 'run-tests.sh' | grep -q . || fail "URL-with-token looks like a secret in repo files"
}
t_allowlist_hash_file_matches_script() { [ "$(cut -d' ' -f1 "$RWDIR/rig-watch.sha256")" = "$(sha256 "$RW")" ] || fail "rig-watch.sha256 is stale: run test/run-tests.sh --update-hash"; }

# ------------------------------------------------------------------ forced command (rig side)
ro_setup() {
  new_env; export RW_ALLOW_FILE="$W/allowed.sha256" RW_RO_ENV="$W/ro.env"
  sha256 "$RW" >"$RW_ALLOW_FILE"; : >"$RW_RO_ENV"; unset NOTIFY_URL HEARTBEAT_URL
}
ro() { # command-line [stdin-file]
  SSH_ORIGINAL_COMMAND="$1" bash "$RO" <"${2:-$RW}" >"$W/out" 2>"$W/err"; RC=$?
}
t_ro_runs_approved_script_read_only() {
  ro_setup; before="$(find "$HOME" "$W/repo" -type f | sort | tr '\n' ' ')"
  ro "rig-watch"; [ "$RC" = 0 ] || [ "$RC" = 1 ] || [ "$RC" = 2 ] || fail "rc=$RC"
  has "$W/out" "SUMMARY"; has "$W/out" "STATE BOOT_T="
  [ "$before" = "$(find "$HOME" "$W/repo" -type f | sort | tr '\n' ' ')" ] || fail "forced command wrote files"
}
t_ro_refuses_other_commands() { ro_setup; ro "rm -rf /"; rc_is 126; ro "rig-watch; id"; rc_is 126; ro ""; rc_is 126; hasnt "$W/out" SUMMARY; }
t_ro_refuses_unapproved_script() {
  ro_setup; { cat "$RW"; echo "id"; } >"$W/evil.sh"; ro "rig-watch" "$W/evil.sh"; rc_is 126; has "$W/err" "sha256 not approved"; hasnt "$W/out" SUMMARY
  : >"$RW_ALLOW_FILE"; ro "rig-watch"; rc_is 126
}
t_ro_refuses_non_whitelisted_keys_and_values() {
  ro_setup; ro "rig-watch $(printf 'RW_PSQL=/bin/sh\n' | base64 | tr -d '\n')"; rc_is 126; has "$W/err" "config key not allowed"
  ro "rig-watch $(printf 'RW_UNITS=a;id\n' | base64 | tr -d '\n')"; rc_is 126; has "$W/err" "forbidden characters"
  ro "rig-watch $(printf 'RW_PG_AUTORESTART=on\n' | base64 | tr -d '\n')"; rc_is 126
}
t_ro_pull_mode_never_restarts_pg() {
  ro_setup; echo 2 >"$FX/psql.rc"; echo down >"$FX/psql.err"; printf 'RW_PG_AUTORESTART=on\nRW_PG_DATA=/x\n' >"$RW_RO_ENV"
  ro "rig-watch"; ro "rig-watch $(printf 'RW_CS_PG_FAILS=5\n' | base64 | tr -d '\n')"; has "$W/out" "CHECK postgres FAIL"
  [ ! -f "$W/pgctl.calls" ] || fail "pg_ctl ran in pull mode"
}

# ------------------------------------------------------------------ pull.sh (pve01 side)
pull_setup() {
  ro_setup; PD="$W/cfg"; mkdir -p "$PD/rigs"; export RW_PULL_DIR="$PD" RW_PULL_STATE="$W/pstate" RW_SSH_KEY="$W/key" RO
  printf 'RW_RIGS="rig-good rig-bad rig-down"\nRW_SSH_USER=andrei\nRW_SSH_JUMP=andrei@bastion:2222\n' >"$PD/pull.conf"
  local r
  for r in good bad down; do
    fx_green "$W/fx_rig-$r"; : >"$W/pg_$r.log"
    printf 'RW_SSH_HOST=rig-%s\nRW_UNITS=keyorix-fuzz.service\nRW_PG_PORT=59432\nRW_PG_LOG=%s\nRW_PG_AUTORESTART=on\n' "$r" "$W/pg_$r.log" >"$PD/rigs/rig-$r.conf"
    printf 'https://hc.invalid/PING-%s-SECRET\n' "$r" >"$PD/hc-rig-$r.url"; chmod 600 "$PD/hc-rig-$r.url"
  done
  printf 'https://ntfy.invalid/PULLNTFYSECRET\n' >"$PD/ntfy.url"; chmod 600 "$PD/ntfy.url"
}
pull() { bash "$PULL" "$@" >"$W/out" 2>"$W/err"; RC=$?; }
t_pull_one_green_one_red_one_down() {
  pull_setup; FX="$W/fx_rig-bad"; fast_exit_journal 8; FX="$W/fx"
  pull; rc_is 1
  ncalls PING-good-SECRET 1; ncalls PING-bad-SECRET 0; ncalls PING-down-SECRET 0
  has "$W/out" "rig rig-bad: CHECK fastexit FAIL"; has "$W/out" "rig rig-down: CHECK reach FAIL ssh failed"
  ncalls ntfy.invalid 2; has "$W/curl.calls" "FAIL reach"; has "$W/curl.calls" "FAIL fastexit"
  [ ! -f "$W/pgctl.calls" ] || fail "pg_ctl was called from pull mode"
}
t_pull_unreachable_rig_is_red_no_ping_then_recovers() {
  pull_setup; pull rig-down; rc_is 1; ncalls hc.invalid 0; has "$W/out" "CHECK reach FAIL"
  fx_green "$W/fx_rig-down"; sed -i.bak 's/rig-down/rig-up/' "$PD/rigs/rig-down.conf" 2>/dev/null; rm -f "$PD/rigs/rig-down.conf.bak"
  mv "$W/fx_rig-down" "$W/fx_rig-up"; mv "$PD/rigs/rig-down.conf" "$PD/rigs/rig-up.conf"; cp "$PD/hc-rig-down.url" "$PD/hc-rig-up.url"
  mkdir -p "$W/pstate/rig-up"; cp "$W/pstate/rig-down/as.kv" "$W/pstate/rig-up/as.kv"
  at 300; pull rig-up; rc_is 0; ncalls PING-down-SECRET 1; ncalls "OK reach" 1
}
t_pull_state_lives_on_pull_host_and_detects_new_pg_errors() {
  pull_setup; pull rig-good; rc_is 0; has "$W/pstate/rig-good/cs.kv" PGLOG_OFF=0; has "$W/pstate/rig-good/cs.kv" BOOT_T=
  echo "FATAL:  could not open shared memory segment" >>"$W/pg_good.log"
  at 300; pull rig-good; rc_is 1; has "$W/out" "rig rig-good: CHECK postgres FAIL"; ncalls PING-good-SECRET 1
  [ ! -e "$HOME/.rig-watch" ] || fail "state written under the rig's HOME"
}
t_pull_secret_file_with_open_mode_is_ignored() {
  pull_setup; chmod 644 "$PD/hc-rig-good.url"; pull rig-good; rc_is 0
  ncalls hc.invalid 0; has "$W/err" "must be 600"; hasnt "$W/err" PING-good-SECRET; hasnt "$W/out" PING-good-SECRET
}
t_pull_dry_run_pings_nothing_writes_nothing() {
  pull_setup; pull -n rig-good; rc_is 0; [ ! -e "$W/curl.calls" ] || fail "curl in dry run"; [ ! -e "$W/pstate" ] || fail "state in dry run"
  has "$W/out" "DRYRUN heartbeat"
}
t_pull_urls_and_dsn_never_leak() {
  pull_setup; printf 'RW_PG_DSN=postgres://fuzz:PULLDSNSECRET@127.0.0.1:59432/postgres\n' >>"$PD/rigs/rig-good.conf"
  echo 2 >"$W/fx_rig-good/psql.rc"; echo "failed: postgres://fuzz:PULLDSNSECRET@127.0.0.1:59432/postgres" >"$W/fx_rig-good/psql.err"
  pull -v; pull -v; pull -n -v
  local s; for s in PING-good-SECRET PING-bad-SECRET PULLNTFYSECRET PULLDSNSECRET; do
    grep -rqF "$s" "$W/out" "$W/err" "$W/pstate" && fail "$s leaked"
  done
  ncalls PULLNTFYSECRET 2; has "$W/pstate/rig-good/log" "alert sent"   # one message per red rig (good: PG, down: reach)
}

# ------------------------------------------------------------------ runner
if [ "${1:-}" = "--update-hash" ]; then echo "$(sha256 "$RW")  rig-watch.sh" >"$RWDIR/rig-watch.sha256"; echo updated; exit 0; fi
sel="${1:-}"; pass=0; bad=0
for t in $(declare -F | cut -d' ' -f3 | grep '^t_' | sort); do
  [ -n "$sel" ] && [[ $t != *"$sel"* ]] && continue
  if ( case "$t" in t_ro_*|t_pull_*) : ;; *) new_env ;; esac; "$t" ); then pass=$((pass + 1)); echo "ok   $t"; else bad=$((bad + 1)); echo "FAIL $t"; fi
done
echo "rig-watch tests: $pass passed, $bad failed"
[ "$bad" -eq 0 ]
