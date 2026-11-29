#!/usr/bin/env bash
# janitor.sh — nightly cleanup of what killed fuzz/test processes leave behind on a rig.
#
# A fuzz worker that is SIGKILLed (timeout, OOM, a crash, a deploy) never runs its
# cleanup, so two kinds of throwaway state pile up until the disk fills (keyorix rig,
# 2026-11-29: 94% full, of which ~10 GB were 394 leaked Postgres databases and about
# 2,000 leaked directories under /tmp):
#   1. directories directly under $TMP_ROOT whose names start with a known test prefix
#      and that nothing has touched for $TMP_MAX_AGE_DAYS days;
#   2. throwaway Postgres databases named w<N>_<kind>_<pid>_<n> (the harness's own
#      per-process naming) whose <pid> is no longer a running process.
# It touches NOTHING else: not corpora, findings, fuzz caches, templates/anchors
# (databases without a pid in the name), the Go build cache, or logs. Every action is
# one log line; JANITOR_DRY=1 only prints what it would do.
#
# Install (per rig, user crontab; no sudo):
#   scp janitor.sh <rig>:~/janitor.sh && ssh <rig> chmod +x ~/janitor.sh
#   ssh <rig> 'JANITOR_DRY=1 ~/janitor.sh'                       # look first
#   (crontab -l; echo '17 4 * * * ~/janitor.sh >>~/janitor.log 2>&1') | crontab -
#
# Settings (environment; defaults are the keyorix rig's):
#   TMP_ROOT=/tmp  TMP_MAX_AGE_DAYS=1  TMP_PREFIXES="<space separated>"
#   PSQL=<path to psql>  PG_HOST=127.0.0.1  PG_PORT=59432  PG_USER=fuzz  PG_ADMIN_DB=postgres
#   PG_LIB_DIR=<LD_LIBRARY_PATH for a userspace postgres, optional>
#   PROC_ROOT=/proc  JANITOR_DRY=0  DISK_WARN_PCT=85
set -u

: "${TMP_ROOT:=/tmp}"
: "${TMP_MAX_AGE_DAYS:=1}"
: "${TMP_PREFIXES:=keyorix-admin-restore authzdiff-leg core-pg-canary panic-canary keyorix-crash-consistency pg-err-canary}"
: "${PSQL:=/home/andrei/pgroot/usr/lib/postgresql/16/bin/psql}"
: "${PG_HOST:=127.0.0.1}"
: "${PG_PORT:=59432}"
: "${PG_USER:=fuzz}"
: "${PG_ADMIN_DB:=postgres}"
: "${PG_LIB_DIR:=/home/andrei/pgroot/usr/lib/x86_64-linux-gnu:/home/andrei/pgroot/usr/lib/postgresql/16/lib}"
: "${PROC_ROOT:=/proc}"
: "${JANITOR_DRY:=0}"
: "${DISK_WARN_PCT:=85}"

log() { printf '%s janitor: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

# clean_tmp -> removes stale test directories under $TMP_ROOT (prefix list above), only
# real directories owned by the running user. Prints "removed=<n> kib=<n>".
clean_tmp() {
  local prefix d n=0 kib=0 sz uid
  uid="$(id -u)"
  for prefix in $TMP_PREFIXES; do
    [[ "$prefix" =~ ^[A-Za-z0-9._-]+$ ]] || { log "tmp: skipping unsafe prefix '$prefix'"; continue; }
    while IFS= read -r -d '' d; do
      sz="$(du -sk "$d" 2>/dev/null | cut -f1)"; sz="${sz:-0}"
      if [ "$JANITOR_DRY" = 1 ]; then
        log "tmp: would remove $d (${sz} KiB)"
      else
        rm -rf -- "$d" && { n=$((n + 1)); kib=$((kib + sz)); }
      fi
    done < <(find "$TMP_ROOT" -mindepth 1 -maxdepth 1 -type d -uid "$uid" -name "${prefix}*" -mtime "+$((TMP_MAX_AGE_DAYS - 1))" -print0 2>/dev/null)
  done
  log "tmp: removed=$n kib=$kib"
}

# pg_exec <sql> -> runs one statement against the admin database, quiet, tuples only.
pg_exec() {
  LD_LIBRARY_PATH="${PG_LIB_DIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$PSQL" -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_ADMIN_DB" -qAtc "$1"
}

# pid_is_dead <pid> -> 0 when no such process.
pid_is_dead() { [ ! -d "$PROC_ROOT/$1" ]; }

# clean_pg_dbs -> drops throwaway databases w<N>_<kind>_<pid>_<n> whose pid is gone.
# A name that does not match exactly (templates, anchors, w6_gen_*, fuzz, fuzzb) is never
# touched. A recycled pid only keeps a database (it is left alone), never loses one.
clean_pg_dbs() {
  local names d pid dropped=0 failed=0 kept=0
  if [ ! -x "$PSQL" ]; then log "pg: no psql at $PSQL, skipping"; return 0; fi
  if ! names="$(pg_exec "select datname from pg_database where datname ~ '^w[0-9]+_[a-z]+_[0-9]+_[0-9]+\$' order by datname" 2>/dev/null)"; then
    log "pg: server not reachable at $PG_HOST:$PG_PORT, skipping"; return 0
  fi
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    [[ "$d" =~ ^w[0-9]+_[a-z]+_([0-9]+)_[0-9]+$ ]] || continue
    pid="${BASH_REMATCH[1]}"
    if ! pid_is_dead "$pid"; then kept=$((kept + 1)); continue; fi
    if [ "$JANITOR_DRY" = 1 ]; then log "pg: would drop $d (pid $pid gone)"; continue; fi
    if pg_exec "DROP DATABASE IF EXISTS \"$d\" WITH (FORCE)" >/dev/null 2>&1; then dropped=$((dropped + 1)); else failed=$((failed + 1)); fi
  done <<<"$names"
  log "pg: dropped=$dropped failed=$failed kept_live=$kept"
}

# disk_report <path> -> one line, WARN above DISK_WARN_PCT.
disk_report() {
  local pct
  pct="$(df -P "$1" 2>/dev/null | awk 'NR==2 {gsub("%","",$5); print $5}')"
  [ -n "$pct" ] || return 0
  if [ "$pct" -ge "$DISK_WARN_PCT" ]; then log "WARN: $1 is ${pct}% full (>= ${DISK_WARN_PCT}%)"; else log "disk: $1 ${pct}% full"; fi
}

main() {
  # One instance at a time (a slow DROP must not overlap the next run).
  if command -v flock >/dev/null 2>&1; then
    exec 9>"${TMP_ROOT}/.janitor.lock"
    flock -n 9 || { log "another janitor is running, exiting"; exit 0; }
  fi
  disk_report /
  clean_tmp
  clean_pg_dbs
  disk_report /
}

[ -n "${JANITOR_LIB:-}" ] && return 0 2>/dev/null
main "$@"
