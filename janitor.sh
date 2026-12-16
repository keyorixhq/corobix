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
# (databases without a pid in the name), or logs. Every action is one log line;
# JANITOR_DRY=1 only prints what it would do. Three more duties (keyorix rig, 2026-12-15:
# 91% full and nobody noticed; 25 GB of 52 GB were the Go build cache, ~5 GB old /tmp dirs):
#   3. Go build cache trim: regular files under $GOCACHE_DIR older than GOCACHE_MAX_AGE_DAYS
#      (mtime) go, NEVER anything under <cache>/fuzz (the fuzz corpus cache). Refused, with a
#      log line, unless the directory is not a symlink, is owned by the running user and looks
#      like a go build cache (two-hex-digit subdirectories and a README). 0 disables.
#   4. /tmp report ONLY: top-level entries older than TMP_REPORT_AGE_DAYS whose name matches no
#      TMP_PREFIXES are listed in one line (total and the 5 largest). Never deleted.
#   5. Disk alert: at DISK_WARN_PCT an ntfy message (priority default), at DISK_CRIT_PCT one at
#      priority high; at most once per 24 h per level (state: JANITOR_ALERT_STATE). It names the
#      host, percent, free GiB and the 3 biggest consumers of $HOME (du -x --max-depth=2,
#      60 s limit), never file contents. Without an ntfy configuration it only logs that.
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
#   GOCACHE_DIR=<default: `go env GOCACHE`, else ~/.cache/go-build>  GOCACHE_MAX_AGE_DAYS=3 (0 = off)
#   TMP_REPORT_AGE_DAYS=7  DISK_CRIT_PCT=92
#   ntfy: NOTIFY_URL=<topic url>, else the first line of JANITOR_NTFY_FILE
#         (default ~/.config/crasher-pull/ntfy-url, the file crasher-health.sh uses)
#   JANITOR_ALERT_STATE=~/janitor.alert.state  JANITOR_CURL=curl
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
: "${DISK_CRIT_PCT:=92}"
: "${GOCACHE_MAX_AGE_DAYS:=3}"
: "${TMP_REPORT_AGE_DAYS:=7}"
: "${JANITOR_NTFY_FILE:=$HOME/.config/crasher-pull/ntfy-url}"
: "${JANITOR_ALERT_STATE:=$HOME/janitor.alert.state}"
: "${JANITOR_CURL:=curl}"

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

# file_uid <path> -> numeric owner (GNU stat, else BSD stat).
file_uid() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1" 2>/dev/null; }

# trim_gocache -> deletes regular files older than GOCACHE_MAX_AGE_DAYS from the Go build
# cache. Only inside the two-hex-digit directories, so <cache>/fuzz (fuzz corpus cache) and
# the top-level README/trim.txt are structurally out of reach; empty directories below them
# go afterwards. find -print0 | xargs -0 rm, never find -delete.
trim_gocache() {
  local dir h list n kib
  [ "$GOCACHE_MAX_AGE_DAYS" -gt 0 ] 2>/dev/null || { log "gocache: disabled (GOCACHE_MAX_AGE_DAYS=$GOCACHE_MAX_AGE_DAYS)"; return 0; }
  dir="${GOCACHE_DIR:-}"
  if [ -z "$dir" ] && command -v go >/dev/null 2>&1; then dir="$(go env GOCACHE 2>/dev/null)"; fi
  dir="${dir:-$HOME/.cache/go-build}"
  if [ -L "$dir" ]; then log "gocache: refusing $dir (symlink)"; return 0; fi
  if [ ! -d "$dir" ]; then log "gocache: refusing $dir (not a directory)"; return 0; fi
  if [ "$(file_uid "$dir")" != "$(id -u)" ]; then log "gocache: refusing $dir (not owned by uid $(id -u))"; return 0; fi
  if [ ! -f "$dir/README" ] || [ -z "$(find "$dir" -mindepth 1 -maxdepth 1 -type d -name '[0-9a-f][0-9a-f]' -print -quit 2>/dev/null)" ]; then
    log "gocache: refusing $dir (does not look like a go build cache: needs README and two-hex-digit subdirectories)"; return 0
  fi
  list="$(mktemp "${TMPDIR:-/tmp}/janitor-gocache.XXXXXX")" || { log "gocache: no temp file, skipping"; return 0; }
  for h in "$dir"/[0-9a-f][0-9a-f]; do
    [ -d "$h" ] && [ ! -L "$h" ] || continue
    find "$h" -type f -mmin "+$((GOCACHE_MAX_AGE_DAYS * 1440))" -print0 2>/dev/null
  done > "$list"
  n="$(tr -cd '\0' < "$list" | wc -c | tr -d ' ')"
  kib=0
  if [ "$n" -gt 0 ]; then
    kib="$(xargs -0 du -k < "$list" 2>/dev/null | awk '{s+=$1} END {print s+0}')"
  fi
  if [ "$JANITOR_DRY" = 1 ]; then
    log "gocache: would remove files=$n kib=$kib (older than ${GOCACHE_MAX_AGE_DAYS}d) in $dir"
  else
    if [ "$n" -gt 0 ]; then xargs -0 rm -f -- < "$list"; fi
    for h in "$dir"/[0-9a-f][0-9a-f]; do
      [ -d "$h" ] && [ ! -L "$h" ] || continue
      find "$h" -mindepth 1 -type d -empty -print0 2>/dev/null | xargs -0 rmdir 2>/dev/null
    done
    log "gocache: removed files=$n kib=$kib (older than ${GOCACHE_MAX_AGE_DAYS}d) in $dir"
  fi
  rm -f "$list"
}

# report_tmp -> ONE line listing old top-level entries of $TMP_ROOT that match no cleanup
# prefix (total and the 5 largest). Report only, nothing is ever deleted here.
report_tmp() {
  local out total prefix name sz n=0 top="" skip
  [ "$TMP_REPORT_AGE_DAYS" -gt 0 ] 2>/dev/null || return 0
  out="$(mktemp "${TMPDIR:-/tmp}/janitor-tmprep.XXXXXX")" || return 0
  total=0
  while IFS= read -r -d '' p; do
    name="${p##*/}"; skip=0
    [ "$name" = .janitor.lock ] && continue
    for prefix in $TMP_PREFIXES; do case "$name" in "$prefix"*) skip=1 ;; esac; done
    [ "$skip" = 1 ] && continue
    sz="$(du -sk "$p" 2>/dev/null | cut -f1)"; sz="${sz:-0}"
    n=$((n + 1)); total=$((total + sz))
    printf '%s\t%s\n' "$sz" "$(printf '%s' "$name" | tr -c 'A-Za-z0-9._@+=-' '?')" >> "$out"
  done < <(find "$TMP_ROOT" -mindepth 1 -maxdepth 1 -mmin "+$((TMP_REPORT_AGE_DAYS * 1440))" -print0 2>/dev/null)
  top="$(sort -rn "$out" | head -5 | awk -F'\t' '{printf "%s%s=%sKiB", (NR>1?", ":""), $2, $1}')"
  rm -f "$out"
  log "tmp-report: unmanaged entries older than ${TMP_REPORT_AGE_DAYS}d under $TMP_ROOT: count=$n kib=$total (report only, nothing deleted) largest: ${top:-none}"
}

# disk_pct <path> -> integer percent used (empty when unknown).
disk_pct() { df -P "$1" 2>/dev/null | awk 'NR==2 {gsub("%","",$5); print $5}'; }

# disk_report <path> -> one line, WARN above DISK_WARN_PCT.
disk_report() {
  local pct
  pct="$(disk_pct "$1")"
  [ -n "$pct" ] || return 0
  if [ "$pct" -ge "$DISK_WARN_PCT" ]; then log "WARN: $1 is ${pct}% full (>= ${DISK_WARN_PCT}%)"; else log "disk: $1 ${pct}% full"; fi
}

# top_consumers -> the 3 biggest directories below $HOME as "path (x.y GiB)", within 60 s.
# Names and sizes only. Empty when du is too slow or fails.
top_consumers() {
  local raw rc=0 t=""
  command -v timeout >/dev/null 2>&1 && t="timeout 60"
  # shellcheck disable=SC2086
  raw="$($t du -x -k --max-depth=2 "$HOME" 2>/dev/null)" || rc=$?
  [ "$rc" -ne 124 ] || { log "alert: du of $HOME timed out, consumers skipped"; return 0; }
  printf '%s\n' "$raw" | sort -rn | awk -F'\t' -v home="$HOME" '$2 != home && NF == 2 {printf "%s%s (%.1f GiB)", (n++ ? ", " : ""), $2, $1/1048576; if (n == 3) exit}'
}

# ntfy_url -> prints the configured topic URL, or nothing.
ntfy_url() {
  local u="${NOTIFY_URL:-}"
  [ -n "$u" ] || { [ -r "$JANITOR_NTFY_FILE" ] && u="$(head -n1 "$JANITOR_NTFY_FILE")"; }
  [[ "$u" =~ ^https?://[A-Za-z0-9./_:-]+$ ]] && printf '%s' "$u"
  return 0
}

# ntfy_send <priority> <title> <body> -> 0 when curl succeeded. Headers stay ASCII.
ntfy_send() {
  local url; url="$(ntfy_url)"; [ -n "$url" ] || return 1
  "$JANITOR_CURL" -fsS -m 15 -H "Title: $2" -H "Priority: $1" -d "$3" "$url" >/dev/null 2>&1
}

# disk_alert <path> -> ntfy when <path> is at DISK_WARN_PCT (priority default) or DISK_CRIT_PCT
# (priority high), at most once per 24 h per level. State: "<level> TAB <epoch>" lines in
# $JANITOR_ALERT_STATE, rewritten only after a send that succeeded (a failed send is retried
# next run). No ntfy configuration = a log line, still exit 0.
disk_alert() {
  local pct level prio now last free host msg cons tmp
  pct="$(disk_pct "$1")"; [ -n "$pct" ] || return 0
  if [ "$pct" -ge "$DISK_CRIT_PCT" ]; then level=crit; prio=high
  elif [ "$pct" -ge "$DISK_WARN_PCT" ]; then level=warn; prio=default
  else return 0; fi
  now="${JANITOR_NOW:-$(date -u +%s)}"
  last="$(awk -F'\t' -v l="$level" '$1 == l {print $2}' "$JANITOR_ALERT_STATE" 2>/dev/null | tail -n1)"
  if [[ "${last:-}" =~ ^[0-9]+$ ]] && [ $((now - last)) -lt 86400 ]; then
    log "alert: $level already sent in the last 24 h, not repeating"; return 0
  fi
  if [ -z "$(ntfy_url)" ]; then log "alert: $1 is ${pct}% full ($level) but no ntfy configuration (NOTIFY_URL / $JANITOR_NTFY_FILE), not sent"; return 0; fi
  if [ "$JANITOR_DRY" = 1 ]; then log "alert: would send $level (priority $prio) for $1 at ${pct}%"; return 0; fi
  free="$(df -Pk "$1" 2>/dev/null | awk 'NR==2 {printf "%.1f", $4/1048576}')"
  host="$(hostname 2>/dev/null || echo unknown)"
  cons="$(top_consumers)"
  msg="$host: $1 is ${pct}% full, ${free:-?} GiB free (warn ${DISK_WARN_PCT}%, crit ${DISK_CRIT_PCT}%)."
  [ -z "$cons" ] || msg="$msg Biggest under \$HOME: $cons."
  if ntfy_send "$prio" "janitor $host disk ${pct}%" "$msg"; then
    mkdir -p "$(dirname "$JANITOR_ALERT_STATE")" 2>/dev/null
    tmp="$JANITOR_ALERT_STATE.tmp.$$"
    { awk -F'\t' -v l="$level" '$1 != l' "$JANITOR_ALERT_STATE" 2>/dev/null; printf '%s\t%s\n' "$level" "$now"; } > "$tmp" && mv "$tmp" "$JANITOR_ALERT_STATE"
    log "alert: sent $level (priority $prio) for $1 at ${pct}%"
  else
    log "alert: sending $level failed, will retry next run"
  fi
}

main() {
  # One instance at a time (a slow DROP must not overlap the next run).
  if command -v flock >/dev/null 2>&1; then
    exec 9>"${TMP_ROOT}/.janitor.lock"
    flock -n 9 || { log "another janitor is running, exiting"; exit 0; }
  fi
  disk_report /
  clean_tmp
  report_tmp
  trim_gocache
  clean_pg_dbs
  disk_report /
  disk_alert /
}

[ -n "${JANITOR_LIB:-}" ] && return 0 2>/dev/null
main "$@"
