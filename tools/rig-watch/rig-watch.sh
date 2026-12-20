#!/usr/bin/env bash
# rig-watch.sh — one-shot health watchdog for a fuzz rig. Silence means "all fine".
#
# Checks (each switchable with RW_CHECK_<NAME>=off, thresholds in rig-watch.conf):
#   service   units active, restart counter growth in the last hour
#   progress  newest "=== fuzzing X" journal line not older than a multiple of the slice
#   fastexit  share of slices that ended "exited N with no reproducer" within seconds
#   postgres  select 1 as the fuzz role; new shared-memory errors / FATAL bursts in the PG log
#   resources disk, fuzz-cache disk, /dev/shm, MemAvailable, OOM kills (last hour), load
#   git       runner checkout not stale, remote reachable (ls-remote)
#   reboot    boot time changed: grace window, then ONE "host rebooted" message
#   clock     NTP synchronised
#   (selftest: optional daily "alive" message, handled by the alert stage)
#
# Output (stdout): "CHECK <name> OK|FAIL|UNKNOWN <reason>", "EVENT ...", "SUMMARY ...".
# Standalone runs print only non-OK lines (quiet under cron); -v prints all.
# UNKNOWN = could not read; it is never reported as OK and blocks the heartbeat.
# Exit: 0 all OK, 1 any FAIL, 2 UNKNOWN only, 3 usage/config error.
#
# Modes:
#   standalone  state in $RW_STATE_DIR (default ~/.rig-watch), alerts to NOTIFY_URL,
#               HEARTBEAT_URL pinged only when every check is OK.
#   pull        (RW_MODE=pull, set by rig-watch-ro.sh) read-only: no files written, no
#               network sends, no pg_ctl. Check state arrives as RW_CS_<KEY> env and goes
#               back as "STATE KEY=VALUE" lines; tools/rig-watch/pull.sh keeps it.
#
# Secrets: NOTIFY_URL, HEARTBEAT_URL and RW_PG_DSN are never printed or logged (every
# message passes through redact) and are handed to curl on stdin, not argv.
#
# Usage: rig-watch.sh [-c conf] [-n|--dry-run] [-v] [--test-notify] [--version] [-h]
# shellcheck disable=SC2153,SC2015,SC2317 # config vars come from defaults(); A&&B||C is intended
set -u

RW_VERSION=1 # printed by --version

# ---------------------------------------------------------------- helpers
have() { command -v "$1" >/dev/null 2>&1; }
# rw_to <secs> cmd...: run under timeout when the rig has it.
rw_to() { local t="$1"; shift; if have timeout; then timeout "$t" "$@"; else "$@"; fi; }
now_epoch() { printf '%s' "${RW_NOW:-$(date +%s)}"; }
epoch_iso() { date -u -d "@$1" +%FT%TZ 2>/dev/null || date -u -r "$1" +%FT%TZ 2>/dev/null || printf '%s' "$1"; }
# iso_epoch 2026-12-19T22:03:11Z -> epoch (pure bash: no GNU date needed).
iso_epoch() {
  local s="$1" y m d era yoe mp doy doe
  [[ $s =~ ^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$ ]] || return 1
  y=$((10#${BASH_REMATCH[1]})); m=$((10#${BASH_REMATCH[2]})); d=$((10#${BASH_REMATCH[3]}))
  [ "$m" -le 2 ] && y=$((y - 1))
  era=$((y / 400)); yoe=$((y - era * 400)); mp=$(((m + 9) % 12))
  doy=$(((153 * mp + 2) / 5 + d - 1)); doe=$((yoe * 365 + yoe / 4 - yoe / 100 + doy))
  printf '%s' $(((era * 146097 + doe - 719468) * 86400 + 10#${BASH_REMATCH[4]} * 3600 + 10#${BASH_REMATCH[5]} * 60 + 10#${BASH_REMATCH[6]}))
}
# redact: replace every secret value with *** and flatten to one short line.
redact() {
  local s="$*" v
  for v in "${NOTIFY_URL:-}" "${HEARTBEAT_URL:-}" "${RW_PG_DSN:-}" "${RW_NTFY_URL:-}"; do
    [ -n "$v" ] && s="${s//"$v"/***}"
  done
  s="${s//$'\n'/ }"; s="${s//$'\r'/ }"
  printf '%.220s' "$s"
}
rw_log() {
  [ "${RW_MODE:-}" = pull ] && [ -z "${RW_LOG:-}" ] && return 0
  [ -n "${RW_LOG:-}" ] || return 0
  [ "${DRY:-0}" = 1 ] && return 0
  if [ -f "$RW_LOG" ] && [ "$(wc -c <"$RW_LOG")" -gt 1048576 ]; then
    tail -n 2000 "$RW_LOG" >"$RW_LOG.tmp" && mv "$RW_LOG.tmp" "$RW_LOG"
  fi
  printf '[%s] %s\n' "$(epoch_iso "$(now_epoch)")" "$(redact "$*")" >>"$RW_LOG"
}
# kv state files: KEY=VALUE per line, parsed (never sourced). No namerefs: bash 4.0 is enough.
kv_read() { # file -> valid KEY=VALUE lines
  local k v
  [ -r "$1" ] || return 0
  while IFS='=' read -r k v; do [[ $k =~ ^[A-Za-z0-9_]+$ ]] && printf '%s=%s\n' "$k" "$v"; done <"$1"
  return 0
}
cs_load() { local k v; while IFS='=' read -r k v; do CS["$k"]="$v"; done < <(kv_read "$1"); }
as_load() { local k v; while IFS='=' read -r k v; do AS["$k"]="$v"; done < <(kv_read "$1"); }
kv_write() { # file; lines on stdin
  if [ "$DRY" = 1 ]; then cat >/dev/null; return 0; fi
  sort >"$1.tmp" && mv "$1.tmp" "$1"
}
cs_save() { local k; for k in "${!CS[@]}"; do printf '%s=%s\n' "$k" "${CS[$k]}"; done | kv_write "$1"; }
as_save() { local k; for k in "${!AS[@]}"; do printf '%s=%s\n' "$k" "${AS[$k]}"; done | kv_write "$1"; }
# conf files: KEY=VALUE lines, only whitelisted keys, quotes stripped, never sourced.
conf_pairs() { # file -> sanitized KEY=VALUE lines on stdout
  local line k v
  [ -r "$1" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    [[ $line == '#'* || -z $line ]] && continue
    line="${line#export }"
    k="${line%%=*}"; v="${line#*=}"
    [[ $k =~ ^(RW_[A-Z0-9_]+|NOTIFY_URL|HEARTBEAT_URL)$ ]] || continue
    if [[ $v == \"* ]]; then v="${v#\"}"; v="${v%%\"*}"
    elif [[ $v == \'* ]]; then v="${v#\'}"; v="${v%%\'*}"
    else v="${v%%[[:space:]]#*}"; v="${v%"${v##*[![:space:]]}"}"; fi    # unquoted: drop " # comment" and trailing blanks
    printf '%s=%s\n' "$k" "$v"
  done <"$1"
}
load_conf() { # file; env wins over the file
  local k v
  while IFS='=' read -r k v; do [ -z "${!k+x}" ] && printf -v "$k" '%s' "$v"; done < <(conf_pairs "$1")
  return 0
}
# fuzz.conf is shell syntax: take NOTIFY_URL by parsing, never by sourcing.
read_notify_from_fuzz_conf() {
  local f="${RW_FUZZ_CONF:-${FUZZ_CONF:-}}" line v
  [ -n "$f" ] && [ -r "$f" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"; line="${line#export }"
    [[ $line == NOTIFY_URL=* ]] || continue
    v="${line#NOTIFY_URL=}"; v="${v%%[[:space:]]#*}"
    v="${v%\"}"; v="${v#\"}"; v="${v%\'}"; v="${v#\'}"
    NOTIFY_URL="$v"
  done <"$f"
}

defaults() {
  local d k v
  d=(RW_UNITS="" RW_RUNNER_UNITS="" RW_SCOPE=system RW_RESTARTS_MAX=3
     RW_SLICE_SECS=3600 RW_PROGRESS_MULT=3 RW_SLICE_HARD_SECS=14400 RW_JOURNAL_LINES=3000
     RW_FASTEXIT_WINDOW=3600 RW_FASTEXIT_SECS=30 RW_FASTEXIT_COUNT=5 RW_FASTEXIT_PCT=20 RW_FASTEXIT_MIN_SLICES=5
     RW_PG_DSN="" RW_PG_HOST=127.0.0.1 RW_PG_PORT="" RW_PG_USER=fuzz RW_PG_DB=postgres RW_PSQL=psql
     RW_PG_LOG="" RW_PG_FATAL_MAX=10 RW_PG_AUTORESTART=off RW_PG_CTL=pg_ctl RW_PG_DATA="" RW_PG_RESTART_MIN_SECS=1800
     RW_DISK_ROOT_PCT=90 RW_DISK_CACHE_PATH="" RW_DISK_CACHE_PCT=90 RW_SHM_PCT=80 RW_MEM_MIN_MB=512 RW_OOM_MAX=1 RW_LOAD_FACTOR=4
     RW_GIT_DIR="" RW_GIT_REMOTE=origin RW_GIT_BRANCH=main RW_GIT_MAX_AGE_H=48 RW_GIT_TIMEOUT=20
     RW_REBOOT_DELAY_SECS=300 RW_ALERT_INTERVAL=3600 RW_SELFTEST=off RW_PROC=/proc RW_MODE=standalone
     RW_STATE_DIR="$HOME/.rig-watch" RW_LABEL="" NOTIFY_URL="" HEARTBEAT_URL="")
  for d in "${d[@]}"; do k="${d%%=*}"; v="${d#*=}"; [ -z "${!k+x}" ] && printf -v "$k" '%s' "$v"; done
  [ -n "$RW_RUNNER_UNITS" ] || RW_RUNNER_UNITS="$RW_UNITS"
  [ -n "$RW_LABEL" ] || RW_LABEL="$(hostname -s 2>/dev/null || hostname)"
  return 0
}

# ---------------------------------------------------------------- results
declare -A CS=() AS=() ST=()
ORDER=()
OUT=""
VERBOSE=0
DRY=0
GRACE=0
ALL_GREEN=1

emit() { # line: always recorded; shown when not a plain OK (or -v, or pull mode)
  OUT+="$1"$'\n'
  case "$1" in
    "CHECK "*" OK"*|SUMMARY*|EVENT*) { [ "$VERBOSE" = 1 ] || [ "$RW_MODE" = pull ]; } && printf '%s\n' "$1" ;;
    *) printf '%s\n' "$1" ;;
  esac
  return 0
}
res() { # name status reason
  local r; r="$(redact "$3")"
  ORDER+=("$1"); ST[$1]="$2"
  emit "CHECK $1 $2 $r"
}
enabled() { local v="RW_CHECK_${1^^}"; [ "${!v:-on}" != off ]; }
unit_key() { local k="${1//[^A-Za-z0-9]/_}"; printf '%s' "${k^^}"; }
scope_args() { SC=(); JC=(); [ "$RW_SCOPE" = user ] && { SC=(--user); JC=(--user); }; return 0; }

# ---------------------------------------------------------------- journal cache
# One journalctl per runner unit, shared by progress and fastexit.
JOURNAL_DONE=0
declare -A JFILE=() JERR=()
load_journals() {
  local u f; [ "$JOURNAL_DONE" = 1 ] && return 0; JOURNAL_DONE=1
  for u in $RW_RUNNER_UNITS; do
    f="$TMP/j.$(unit_key "$u")"
    if ! have journalctl; then JERR[$u]="journalctl missing"; continue; fi
    if rw_to 30 journalctl ${JC[@]+"${JC[@]}"} -u "$u" -n "$RW_JOURNAL_LINES" --no-pager -o cat >"$f" 2>"$f.err"; then
      JFILE[$u]="$f"
    else
      JERR[$u]="journalctl failed: $(head -c 120 "$f.err")"
    fi
  done
  return 0
}

# ---------------------------------------------------------------- checks
chk_service() {
  local u act n key samples new="" s t v oldest="" growth bad="" unk="" cnt=0 now="$NOW"
  have systemctl || { res service UNKNOWN "systemctl missing"; return; }
  for u in $RW_UNITS; do
    cnt=$((cnt + 1))
    act="$(rw_to 15 systemctl ${SC[@]+"${SC[@]}"} is-active "$u" 2>/dev/null)"
    [ -n "$act" ] || { unk+="$u(unreadable) "; continue; }
    [ "$act" = active ] || bad+="$u=$act "
    n="$(rw_to 15 systemctl ${SC[@]+"${SC[@]}"} show -p NRestarts --value "$u" 2>/dev/null)"
    [[ $n =~ ^[0-9]+$ ]] || continue
    key="NR_$(unit_key "$u")"; samples="${CS[$key]:-}"; oldest=""; new=""
    for s in ${samples//,/ }; do
      t="${s%%:*}"; v="${s##*:}"
      [[ $t =~ ^[0-9]+$ && $v =~ ^[0-9]+$ ]] || continue
      [ $((now - t)) -le 3900 ] || continue
      new+="$s,"
      [ -z "$oldest" ] && [ $((now - t)) -le 3600 ] && oldest="$v"
    done
    [ -z "$oldest" ] && [ -n "$new" ] && oldest="${new%%,*}" && oldest="${oldest##*:}"
    CS[$key]="${new}${now}:${n}"
    if [ -n "$oldest" ] && [ "$n" -ge "$oldest" ]; then
      growth=$((n - oldest))
      [ "$growth" -gt "$RW_RESTARTS_MAX" ] && bad+="$u restarted $growth times in 1h (max $RW_RESTARTS_MAX) "
    fi
  done
  if [ -n "$bad" ]; then res service FAIL "${bad% }${unk:+; unreadable: ${unk% }}"
  elif [ -n "$unk" ]; then res service UNKNOWN "cannot read ${unk% }"
  else res service OK "$cnt unit(s) active"; fi
}

# journal line -> "epoch|rest" for lines "[ISO] msg"
jline_ts() { local l="$1" ts; [[ $l == \[*\]\ * ]] || return 1; ts="${l#\[}"; ts="${ts%%\]*}"; iso_epoch "$ts"; }

chk_progress() {
  local u last l e age lim hard bad="" unk="" name="" cnt=0
  load_journals
  for u in $RW_RUNNER_UNITS; do
    cnt=$((cnt + 1))
    [ -n "${JFILE[$u]:-}" ] || { unk+="$u(${JERR[$u]:-no journal}) "; continue; }
    last="$(grep -F '=== fuzzing ' "${JFILE[$u]}" | tail -n 1)"
    if [ -z "$last" ]; then bad+="$u: no '=== fuzzing' line in last $RW_JOURNAL_LINES journal lines "; continue; fi
    e="$(jline_ts "$last")" || { unk+="$u(unparsable slice line) "; continue; }
    name="${last#*=== fuzzing }"; name="${name%% *}"
    age=$((NOW - e)); lim=$((RW_SLICE_SECS * RW_PROGRESS_MULT)); hard="$RW_SLICE_HARD_SECS"
    if [ "$hard" -gt 0 ] && [ "$age" -gt "$hard" ]; then bad+="$u: slice $name running ${age}s, hard limit ${hard}s "
    elif [ "$age" -gt "$lim" ]; then bad+="$u: last slice start ${age}s ago ($name), limit ${lim}s "; fi
  done
  if [ -n "$bad" ]; then res progress FAIL "${bad% }"
  elif [ -n "$unk" ]; then res progress UNKNOWN "${unk% }"
  else res progress OK "$cnt runner(s) rotating"; fi
}

chk_fastexit() {
  local u l e fn rc started=0 fast=0 names="" name unk="" cutoff=$((NOW - RW_FASTEXIT_WINDOW)) n shown=""
  declare -A start=() seen=()
  load_journals
  for u in $RW_RUNNER_UNITS; do
    [ -n "${JFILE[$u]:-}" ] || { unk+="$u(${JERR[$u]:-no journal}) "; continue; }
    start=()
    while IFS= read -r l; do
      e="$(jline_ts "$l")" || continue
      [ "$e" -ge "$cutoff" ] || { [[ $l == *'=== fuzzing '* ]] && { fn="${l#*=== fuzzing }"; start[${fn%% *}]="$e"; }; continue; }
      if [[ $l == *'=== fuzzing '* ]]; then
        fn="${l#*=== fuzzing }"; fn="${fn%% *}"; start[$fn]="$e"; started=$((started + 1))
      elif [[ $l =~ \]\ ([A-Za-z0-9_./-]+)\ exited\ [0-9]+\ with\ no\ reproducer ]]; then
        fn="${BASH_REMATCH[1]}"
        if [ -n "${start[$fn]:-}" ] && [ $((e - start[$fn])) -le "$RW_FASTEXIT_SECS" ]; then
          fast=$((fast + 1))
          [ -z "${seen[$fn]:-}" ] && { seen[$fn]=1; names+="$fn "; }
        fi
      fi
    done < <(grep -E '=== fuzzing |exited [0-9]+ with no reproducer' "${JFILE[$u]}")
  done
  n=0; for name in $names; do n=$((n + 1)); [ "$n" -le 8 ] && shown+="$name,"; done
  shown="${shown%,}"; [ "$n" -gt 8 ] && shown+=" +$((n - 8)) more"
  if [ "$fast" -ge "$RW_FASTEXIT_COUNT" ] || { [ "$started" -ge "$RW_FASTEXIT_MIN_SLICES" ] && [ $((fast * 100)) -gt $((started * RW_FASTEXIT_PCT)) ]; }; then
    res fastexit FAIL "$fast of $started slices exited with no reproducer within ${RW_FASTEXIT_SECS}s in last $((RW_FASTEXIT_WINDOW / 60))min: $shown"
  elif [ -n "$unk" ]; then res fastexit UNKNOWN "${unk% }"
  else res fastexit OK "$fast of $started slices fast-exited in last $((RW_FASTEXIT_WINDOW / 60))min"; fi
}

chk_postgres() {
  local -a args; local out rc err sz off ino new shm fatal r="" bad="" unk="" streak
  [ -n "$RW_PG_DSN$RW_PG_PORT" ] || return 0
  if ! have "$RW_PSQL"; then res postgres UNKNOWN "psql not found ($RW_PSQL)"; return; fi
  if [ -n "$RW_PG_DSN" ]; then args=("$RW_PG_DSN"); else args=(-h "$RW_PG_HOST" -p "$RW_PG_PORT" -U "$RW_PG_USER" -d "$RW_PG_DB"); fi
  out="$(PGCONNECT_TIMEOUT=5 rw_to 15 "$RW_PSQL" "${args[@]}" -XAtqc 'select 1' 2>"$TMP/psql.err")"; rc=$?
  if [ "$rc" -eq 0 ] && [ "$out" = 1 ]; then
    CS[PG_FAILS]=0; r="select 1 ok"
  else
    err="$(head -n 1 "$TMP/psql.err")"; streak=$(( ${CS[PG_FAILS]:-0} + 1 )); CS[PG_FAILS]="$streak"
    bad+="select 1 failed (rc=$rc): ${err:-no error text}; "
    if [ "$RW_PG_AUTORESTART" = on ] && [ "$RW_MODE" != pull ] && [ "$GRACE" = 0 ] && [ "$streak" -ge 2 ] \
       && [ -n "$RW_PG_DATA" ] && have "$RW_PG_CTL" && [ $((NOW - ${CS[PG_RESTART_T]:-0})) -ge "$RW_PG_RESTART_MIN_SECS" ]; then
      rw_to 120 "$RW_PG_CTL" -D "$RW_PG_DATA" restart -m fast -w >/dev/null 2>&1; rc=$?
      CS[PG_RESTART_T]="$NOW"; CS[PG_FAILS]=0
      bad+="auto-restart via pg_ctl attempted (rc=$rc); "
    fi
  fi
  if [ -n "$RW_PG_LOG" ]; then
    if [ ! -r "$RW_PG_LOG" ]; then unk+="PG log unreadable; "
    else
      sz="$(wc -c <"$RW_PG_LOG" | tr -d ' ')"; off="${CS[PGLOG_OFF]:-}"
      ino="$(stat -c %i "$RW_PG_LOG" 2>/dev/null || stat -f %i "$RW_PG_LOG" 2>/dev/null)"
      [ -n "$off" ] && [ "${CS[PGLOG_INO]:-}" != "$ino" ] && off=0   # new file (rotated): all of it is new
      CS[PGLOG_INO]="$ino"
      if [ -z "$off" ]; then r+="; log baseline set"
      else
        [ "$sz" -lt "$off" ] && off=0   # rotated/truncated: everything is new
        new="$(tail -c +$((off + 1)) "$RW_PG_LOG" | head -c 8388608)"
        shm="$(grep -c 'could not open shared memory segment' <<<"$new")"
        fatal="$(grep -c 'FATAL:' <<<"$new")"
        [ "$shm" -gt 0 ] && bad+="PG log: $shm new 'could not open shared memory segment'; "
        [ "$fatal" -gt "$RW_PG_FATAL_MAX" ] && bad+="PG log: $fatal new FATAL lines (max $RW_PG_FATAL_MAX); "
      fi
      CS[PGLOG_OFF]="$sz"
    fi
  fi
  if [ -n "$bad" ]; then res postgres FAIL "${bad%; }${unk:+; ${unk%; }}"
  elif [ -n "$unk" ]; then res postgres UNKNOWN "${unk%; }"
  else res postgres OK "$r"; fi
}

df_pct() { # path -> percent used (stdout) or return 1
  local l p; l="$(rw_to 10 df -P "$1" 2>/dev/null | tail -n 1)" || return 1
  [ -n "$l" ] || return 1
  read -r _ _ _ _ p _ <<<"$l"; p="${p%\%}"
  [[ $p =~ ^[0-9]+$ ]] || return 1
  printf '%s' "$p"
}
chk_resources() {
  local bad="" unk="" ok="" p mem cores load l oom errf
  if p="$(df_pct /)"; then
    if [ "$p" -ge "$RW_DISK_ROOT_PCT" ]; then bad+="root disk ${p}% (max $RW_DISK_ROOT_PCT); "; else ok+="root ${p}%, "; fi
  else unk+="root disk unreadable; "; fi
  if [ -n "$RW_DISK_CACHE_PATH" ]; then
    if p="$(df_pct "$RW_DISK_CACHE_PATH")"; then
      if [ "$p" -ge "$RW_DISK_CACHE_PCT" ]; then bad+="fuzz-cache disk ${p}% (max $RW_DISK_CACHE_PCT); "; else ok+="cache ${p}%, "; fi
    else unk+="fuzz-cache disk unreadable; "; fi
  fi
  if [ "$RW_SHM_PCT" -gt 0 ]; then
    if p="$(df_pct /dev/shm)"; then
      if [ "$p" -ge "$RW_SHM_PCT" ]; then bad+="/dev/shm ${p}% (max $RW_SHM_PCT); "; else ok+="shm ${p}%, "; fi
    else unk+="/dev/shm unreadable; "; fi
  fi
  if [ "$RW_MEM_MIN_MB" -gt 0 ]; then
    mem="$(sed -n 's/^MemAvailable:[[:space:]]*\([0-9]*\) kB.*/\1/p' "$RW_PROC/meminfo" 2>/dev/null)"
    if [[ $mem =~ ^[0-9]+$ ]]; then
      if [ $((mem / 1024)) -lt "$RW_MEM_MIN_MB" ]; then bad+="MemAvailable $((mem / 1024))MB (min $RW_MEM_MIN_MB); "; else ok+="mem $((mem / 1024))MB, "; fi
    else unk+="MemAvailable unreadable; "; fi
  fi
  if [ "$RW_OOM_MAX" -gt 0 ]; then
    errf="$TMP/oom.err"
    if ! have journalctl; then unk+="OOM count: journalctl missing; "
    elif l="$(rw_to 30 journalctl -k --since '1 hour ago' --no-pager -o cat 2>"$errf")" && ! grep -qiE 'insufficient permissions|not seeing messages' "$errf"; then
      oom="$(grep -c 'Killed process' <<<"$l")"
      if [ "$oom" -ge "$RW_OOM_MAX" ]; then bad+="$oom OOM kill(s) in last hour; "; else ok+="oom $oom, "; fi
    else unk+="kernel log unreadable (no journal permission); "; fi
  fi
  if [ "$RW_LOAD_FACTOR" -gt 0 ]; then
    load="$(cut -d' ' -f3 "$RW_PROC/loadavg" 2>/dev/null)"; cores="$(nproc 2>/dev/null || echo 0)"
    if [[ $load =~ ^[0-9]+(\.[0-9]+)?$ ]] && [ "$cores" -gt 0 ]; then
      # 15-min average, compared in hundredths
      l="${load%.*}${load#*.}"; [[ $load == *.* ]] || l="${load}00"; l=$((10#$l))
      if [ "$l" -gt $((cores * RW_LOAD_FACTOR * 100)) ]; then bad+="load15 $load on $cores cores (max ${RW_LOAD_FACTOR}x); "; else ok+="load15 $load, "; fi
    else unk+="load average unreadable; "; fi
  fi
  if [ -n "$bad" ]; then res resources FAIL "${bad%; }${unk:+; unreadable: ${unk%; }}"
  elif [ -n "$unk" ]; then res resources UNKNOWN "${unk%; }"
  else res resources OK "${ok%, }"; fi
}

chk_git() {
  local remote local_sha ct age
  [ -n "$RW_GIT_DIR" ] || return 0
  have git || { res git UNKNOWN "git missing"; return; }
  [ -d "$RW_GIT_DIR" ] || { res git FAIL "checkout $RW_GIT_DIR missing"; return; }
  remote="$(rw_to "$RW_GIT_TIMEOUT" git -C "$RW_GIT_DIR" ls-remote "$RW_GIT_REMOTE" "refs/heads/$RW_GIT_BRANCH" 2>/dev/null)"
  [ -n "$remote" ] || { res git FAIL "ls-remote $RW_GIT_REMOTE $RW_GIT_BRANCH failed or timed out (${RW_GIT_TIMEOUT}s)"; return; }
  remote="${remote%%[[:space:]]*}"
  local_sha="$(git -C "$RW_GIT_DIR" rev-parse HEAD 2>/dev/null)"
  [ -n "$local_sha" ] || { res git UNKNOWN "cannot read local HEAD"; return; }
  if [ "$remote" = "$local_sha" ]; then res git OK "checkout at $RW_GIT_REMOTE/$RW_GIT_BRANCH"; return; fi
  ct="$(git -C "$RW_GIT_DIR" log -1 --format=%ct HEAD 2>/dev/null)"
  [[ $ct =~ ^[0-9]+$ ]] || { res git UNKNOWN "cannot read HEAD commit time"; return; }
  age=$(((NOW - ct) / 3600))
  if [ "$age" -ge "$RW_GIT_MAX_AGE_H" ]; then res git FAIL "checkout behind $RW_GIT_REMOTE/$RW_GIT_BRANCH and HEAD is ${age}h old (max ${RW_GIT_MAX_AGE_H}h)"
  else res git OK "behind remote, HEAD ${age}h old (max ${RW_GIT_MAX_AGE_H}h)"; fi
}

chk_clock() {
  local v
  have timedatectl || { res clock UNKNOWN "timedatectl missing"; return; }
  v="$(rw_to 10 timedatectl show -p NTPSynchronized --value 2>/dev/null)"
  if [ -z "$v" ]; then
    v="$(rw_to 10 timedatectl status 2>/dev/null | sed -n 's/.*synchronized: *\([a-z]*\).*/\1/p' | head -n 1)"
  fi
  case "$v" in
    yes) res clock OK "NTP synchronised" ;;
    no) res clock FAIL "system clock not NTP-synchronised" ;;
    *) res clock UNKNOWN "timedatectl gave no synchronisation state" ;;
  esac
}

# reboot: runs first so GRACE is known to the other checks and the alert stage.
chk_reboot() {
  local bt prev due boot
  bt="$(sed -n 's/^btime[[:space:]]*\([0-9]*\).*/\1/p' "$RW_PROC/stat" 2>/dev/null)"
  [[ $bt =~ ^[0-9]+$ ]] || { res reboot UNKNOWN "boot time unreadable ($RW_PROC/stat)"; return; }
  prev="${CS[BOOT_T]:-}"
  if [ -z "$prev" ]; then CS[BOOT_T]="$bt"
  elif [ $((bt - prev)) -gt 120 ] || [ $((prev - bt)) -gt 120 ]; then
    CS[BOOT_T]="$bt"; CS[REBOOT_BOOT]="$bt"; CS[REBOOT_DUE]=$((NOW + RW_REBOOT_DELAY_SECS))
  fi
  due="${CS[REBOOT_DUE]:-}"
  if [ -n "$due" ]; then
    boot="$(epoch_iso "${CS[REBOOT_BOOT]:-$bt}")"
    if [ "$NOW" -lt "$due" ]; then
      GRACE=1; emit "EVENT grace $due"; res reboot OK "rebooted at $boot, settling for $((due - NOW))s"
    else
      emit "EVENT reboot_report $boot"; unset 'CS[REBOOT_DUE]' 'CS[REBOOT_BOOT]'
      res reboot OK "rebooted at $boot, report due now"
    fi
  else res reboot OK "up since $(epoch_iso "$bt")"; fi
}

# ---------------------------------------------------------------- notifications
# curl gets the URL on stdin (-K -), so it never shows in argv / ps.
curl_url_cfg() { local u="${1//\\/\\\\}"; u="${u//\"/\\\"}"; printf 'url = "%s"\n' "$u"; }
rw_post() { # body prio tags -> 0 on success
  local -a h=(-H "Title: rig-watch $RW_LABEL"); [ -n "${2:-}" ] && h+=(-H "Priority: $2"); [ -n "${3:-}" ] && h+=(-H "Tags: $3")
  have curl || return 1
  curl_url_cfg "$NOTIFY_URL" | curl -K - -fsS -m 10 "${h[@]}" -d "$1" >/dev/null 2>&1
}
rw_ping() { # url -> 0 on success
  have curl || return 1
  curl_url_cfg "$1" | curl -K - -fsS -m 10 --retry 2 -o /dev/null >/dev/null 2>&1
}

# alert stage: input is the report text (CHECK/EVENT lines). Per-check rate limit, one
# OK-after-FAIL line, grace window after reboot, one consolidated message per run.
rw_alert_stage() { # report
  local line n s r p now msgs="" prio=3 ev="" grace=0 ncheck=0 nbad=0 interval="$RW_ALERT_INTERVAL" tags="white_check_mark"
  local -A snap=(); local k
  local -a names=(); local -A cs_status=() cs_reason=()
  now="$(now_epoch)"; ALL_GREEN=1
  while IFS= read -r line; do
    case "$line" in
      "CHECK "*)
        read -r _ n s r <<<"$line"; r="${line#CHECK "$n" "$s"}"; r="${r# }"
        names+=("$n"); cs_status[$n]="$s"; cs_reason[$n]="$r"; ncheck=$((ncheck + 1))
        [ "$s" = OK ] || { ALL_GREEN=0; nbad=$((nbad + 1)); } ;;
      "EVENT reboot_report "*) ev="${line#EVENT reboot_report }" ;;
      "EVENT grace "*) grace=1 ;;
    esac
  done <<<"$1"
  for k in "${!AS[@]}"; do snap[$k]="${AS[$k]}"; done
  if [ -n "$ev" ]; then
    local sv="${cs_status[service]:-n/a}" pg="${cs_status[postgres]:-n/a}" tg="OK"
    [ "${cs_status[progress]:-OK}" = OK ] && [ "${cs_status[fastexit]:-OK}" = OK ] || tg="PROBLEM"
    msgs+="host rebooted at $ev: services $sv, PG $pg, targets $tg"$'\n'
    [ "$nbad" -gt 0 ] && { prio=4; tags="warning"; } || true
    for n in ${names[@]+"${names[@]}"}; do
      s="${cs_status[$n]}"
      [ "$s" = OK ] && continue
      msgs+="$s $n: ${cs_reason[$n]}"$'\n'
      AS[st_$n]="$s"; AS[last_$n]="$now"; AS[alerted_$n]=1; AS[since_$n]="${AS[since_$n]:-$now}"
    done
  elif [ "$grace" = 0 ]; then
    for n in ${names[@]+"${names[@]}"}; do
      s="${cs_status[$n]}"; p="${AS[st_$n]:-OK}"
      if [ "$s" != OK ]; then
        if [ "$p" = OK ]; then AS[since_$n]="$now"; AS[alerted_$n]=0; fi
        if [ "$p" = OK ] || [ $((now - ${AS[last_$n]:-0})) -ge "$interval" ]; then
          msgs+="$s $n: ${cs_reason[$n]}"$'\n'; AS[last_$n]="$now"; AS[alerted_$n]=1; prio=4; tags="warning"
        fi
        AS[st_$n]="$s"
      elif [ "$p" != OK ]; then
        if [ "${AS[alerted_$n]:-0}" = 1 ]; then
          msgs+="OK $n: recovered after $(( (now - ${AS[since_$n]:-$now}) / 60 ))min"$'\n'
        fi
        AS[st_$n]=OK; AS[alerted_$n]=0; unset "AS[last_$n]"
      fi
    done
  fi
  if [ "$RW_SELFTEST" = on ] && [ $((now - ${AS[last_selftest]:-0})) -ge 86400 ]; then
    msgs+="alive: $ncheck checks, $nbad not OK"$'\n'; AS[last_selftest]="$now"
  fi
  [ -n "$msgs" ] || return 0
  msgs="${msgs%$'\n'}"
  if [ "$DRY" = 1 ]; then printf 'DRYRUN notify (prio %s): %s\n' "$prio" "$(redact "$msgs")"; return 0; fi
  if [ -z "$NOTIFY_URL" ]; then
    rw_log "alert not sent: NOTIFY_URL not configured"
    [ "${RW_NOTIFY_OPTIONAL:-0}" = 1 ] || printf 'WARN alert not sent: NOTIFY_URL not configured\n'
  elif rw_post "$msgs" "$prio" "$tags"; then rw_log "alert sent (prio $prio): $(redact "${msgs//$'\n'/ | }")"
  else
    rw_log "alert send FAILED (will retry next run)"; printf 'WARN alert send failed, will retry\n'
    AS=(); for k in "${!snap[@]}"; do AS[$k]="${snap[$k]}"; done
  fi
  return 0
}
rw_heartbeat() { # url
  [ -n "$1" ] || return 0
  [ "$ALL_GREEN" = 1 ] || return 0
  if [ "$DRY" = 1 ]; then printf 'DRYRUN heartbeat would be sent\n'; return 0; fi
  if rw_ping "$1"; then rw_log "heartbeat sent"; else rw_log "heartbeat FAILED"; printf 'WARN heartbeat ping failed\n'; fi
}

# ---------------------------------------------------------------- main
usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; }

main() {
  local conf="${RW_CONF:-$HOME/.rig-watch/rig-watch.conf}" test_notify=0 rc=0 nf=0 nu=0 k
  while [ $# -gt 0 ]; do
    case "$1" in
      -c) conf="${2:-}"; shift ;;
      -n|--dry-run) DRY=1 ;;
      -v) VERBOSE=1 ;;
      --test-notify) test_notify=1 ;;
      --version) echo "rig-watch $RW_VERSION"; return 0 ;;
      -h|--help) usage; return 0 ;;
      *) echo "rig-watch: unknown argument $1" >&2; return 3 ;;
    esac
    shift
  done
  load_conf "$conf"; defaults; scope_args
  [ -n "$NOTIFY_URL" ] || read_notify_from_fuzz_conf
  NOW="$(now_epoch)"
  TMP="$(mktemp -d "${TMPDIR:-/tmp}/rigwatch.XXXXXX")" || { echo "rig-watch: no temp dir" >&2; return 3; }
  trap 'rm -rf "$TMP"' EXIT
  if [ "$RW_MODE" = pull ]; then
    RW_LOG=""
    while IFS= read -r k; do CS[${k#RW_CS_}]="${!k}"; done < <(compgen -A variable RW_CS_)
  else
    if [ "$DRY" = 0 ]; then
      { mkdir -p "$RW_STATE_DIR" && chmod 700 "$RW_STATE_DIR"; } || { echo "rig-watch: cannot create $RW_STATE_DIR" >&2; return 3; }
    fi
    : "${RW_LOG:=$RW_STATE_DIR/rig-watch.log}"
    cs_load "$RW_STATE_DIR/cs.kv"; as_load "$RW_STATE_DIR/as.kv"
  fi
  if [ "$test_notify" = 1 ]; then
    [ -n "$NOTIFY_URL" ] || { echo "rig-watch: NOTIFY_URL not configured" >&2; return 3; }
    if [ "$DRY" = 1 ]; then echo "DRYRUN test notification would be sent"; return 0; fi
    rw_post "test message from $RW_LABEL" 3 white_check_mark && echo "test notification sent" || { echo "test notification FAILED" >&2; return 1; }
    return 0
  fi

  chk_reboot
  enabled service && [ -n "$RW_UNITS" ] && chk_service
  enabled progress && [ -n "$RW_RUNNER_UNITS" ] && chk_progress
  enabled fastexit && [ -n "$RW_RUNNER_UNITS" ] && chk_fastexit
  enabled postgres && chk_postgres
  enabled resources && chk_resources
  enabled git && chk_git
  enabled clock && chk_clock

  for k in ${ORDER[@]+"${ORDER[@]}"}; do
    case "${ST[$k]}" in FAIL) nf=$((nf + 1)) ;; UNKNOWN) nu=$((nu + 1)) ;; esac
  done
  [ "$nf" -gt 0 ] && rc=1 || { [ "$nu" -gt 0 ] && rc=2; }
  emit "SUMMARY checks=${#ORDER[@]} fail=$nf unknown=$nu host=$RW_LABEL"
  if [ "$RW_MODE" = pull ]; then
    for k in "${!CS[@]}"; do printf 'STATE %s=%s\n' "$k" "${CS[$k]}"; done
  else
    cs_save "$RW_STATE_DIR/cs.kv"
    rw_log "run: checks=${#ORDER[@]} fail=$nf unknown=$nu"
    rw_alert_stage "$OUT"
    as_save "$RW_STATE_DIR/as.kv"
    rw_heartbeat "$HEARTBEAT_URL"
  fi
  return "$rc"
}

# Sourced as a library (tools/rig-watch/pull.sh, tests): define functions only.
if [ -n "${RIG_WATCH_LIB:-}" ]; then return 0 2>/dev/null || exit 0; fi
main "$@"
