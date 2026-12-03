#!/usr/bin/env bash
# crasher-health.sh — hourly watchdog for the pull -> process -> fuzz-corpus chain. It answers
# "is the scheme still working?" from files the chain itself writes, and says so when it is not:
#   1. heartbeat   crasher-pull.sh writes $CP_STATE/heartbeat at the end of every pass. Older than
#                  CH_MAX_PASS_AGE (default 1800 s = three missed 10-minute passes), or missing
#                  -> ALERT "puller stopped" (laptop asleep for long, launchd job unloaded, ...).
#   2. last pass   the same file: crashers failed/left on a host in the last pass -> ALERT.
#   3. backlog     a ledger "pulled-ok" crasher still not in processed.tsv after CH_MAX_BACKLOG_AGE
#                  (default 7200 s) -> the processing step is stuck: ALERT, and run it once more
#                  (no arguments, like every trigger).
# Every run prints one status line to stdout ("ok ..." or "ALERT ..."); the log is the history.
# An ALERT also goes to the ntfy topic (CH_NTFY_FILE, one line, a URL) when configured, but at most
# once per CH_REALERT_SECS (default 6 h) per distinct problem, so an hour-by-hour outage is one push.
# Exit: 0 healthy, 1 any ALERT.
set -uo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE=${CP_STATE:-$HOME/.crasher-pull}
CP_LEDGER=${CP_LEDGER:-$CP_STATE/ledger.tsv}
CPR_PROCESSED=${CPR_PROCESSED:-$CP_STATE/processed.tsv}
CH_PROCESS=${CH_PROCESS:-$SELF_DIR/crasher-process.sh}
CH_NTFY_FILE=${CH_NTFY_FILE:-$HOME/.config/crasher-pull/ntfy-url}
CH_CURL=${CH_CURL:-curl}
CH_MAX_PASS_AGE=${CH_MAX_PASS_AGE:-1800}
CH_MAX_BACKLOG_AGE=${CH_MAX_BACKLOG_AGE:-7200}
CH_REALERT_SECS=${CH_REALERT_SECS:-21600}
CH_NOW=${CH_NOW:-$(date -u +%s)}          # tests pin the clock

ALERTS=()
alert() { ALERTS+=("$1"); }

# 1 + 2: heartbeat
if [ ! -f "$CP_STATE/heartbeat" ]; then
  alert "puller has never completed a pass (no heartbeat)"
else
  IFS=$'\t' read -r hb_ts _hb_hosts hb_handled hb_failed < "$CP_STATE/heartbeat"
  if ! [[ "${hb_ts:-}" =~ ^[0-9]+$ ]]; then
    alert "heartbeat file is unreadable"
  else
    age=$((CH_NOW - hb_ts))
    [ "$age" -le "$CH_MAX_PASS_AGE" ] || alert "puller stopped: last pass finished $((age / 60)) min ago (limit $((CH_MAX_PASS_AGE / 60)))"
    [ "${hb_failed:-0}" = "0" ] || alert "last pass left or failed ${hb_failed} crasher(s) on a host"
  fi
fi

# 3: pulled but never processed
backlog=0; oldest=0
if [ -f "$CP_LEDGER" ]; then
  while IFS=$'\t' read -r ts host target hash status _; do
    [ "$status" = "pulled-ok" ] || continue
    if [ -f "$CPR_PROCESSED" ] && awk -F'\t' -v h="$host" -v t="$target" -v x="$hash" '$2==h && $3==t && $4==x {f=1} END{exit !f}' "$CPR_PROCESSED"; then continue; fi
    t_epoch=$(date -u -j -f '%Y-%m-%dT%H:%M:%SZ' "$ts" +%s 2>/dev/null || date -u -d "$ts" +%s 2>/dev/null || echo 0)
    [ "$t_epoch" -gt 0 ] || continue
    a=$((CH_NOW - t_epoch))
    if [ "$a" -gt "$CH_MAX_BACKLOG_AGE" ]; then backlog=$((backlog + 1)); [ "$a" -le "$oldest" ] || oldest=$a; fi
  done < "$CP_LEDGER"
fi
if [ "$backlog" -gt 0 ]; then
  alert "$backlog pulled crasher(s) not processed for over $((CH_MAX_BACKLOG_AGE / 60)) min (oldest $((oldest / 60)) min); re-running the processing step"
  [ ! -x "$CH_PROCESS" ] || "$CH_PROCESS" < /dev/null >> "$CP_STATE/process.log" 2>&1 || true # GUARD:retry-no-args
fi

if [ "${#ALERTS[@]}" -eq 0 ]; then
  echo "ok: last pass $(( (CH_NOW - ${hb_ts:-0}) / 60 )) min ago, handled=${hb_handled:-0}, failed=${hb_failed:-0}, backlog=0"
  rm -f "$CP_STATE/health.last-alert"
  exit 0
fi

msg=$(printf '%s; ' "${ALERTS[@]}"); msg=${msg%; }
echo "ALERT $msg"
key=$(printf '%s' "$msg" | sed 's/[0-9]\{1,\}//g')       # same problem, different minute counts = same alert
last_key=""; last_ts=0
[ ! -f "$CP_STATE/health.last-alert" ] || IFS=$'\t' read -r last_ts last_key < "$CP_STATE/health.last-alert"
if [ "$last_key" != "$key" ] || [ $((CH_NOW - ${last_ts:-0})) -ge "$CH_REALERT_SECS" ]; then
  if [ -r "$CH_NTFY_FILE" ]; then
    url=$(head -n1 "$CH_NTFY_FILE")
    [[ "$url" =~ ^https://[A-Za-z0-9./_-]+$ ]] && "$CH_CURL" -s -m 15 -H 'Title: crasher pipeline' -d "$msg" "$url" > /dev/null 2>&1
  fi
  mkdir -p "$CP_STATE"; printf '%s\t%s\n' "$CH_NOW" "$key" > "$CP_STATE/health.last-alert"
fi
exit 1
