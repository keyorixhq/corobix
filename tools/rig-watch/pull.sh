#!/usr/bin/env bash
# pull.sh — run on the watchdog host (pve01) from a user crontab every 5 minutes.
# For each rig: pipes the unchanged rig-watch.sh over ssh (through the bastion) to the
# forced command rig-watch-ro.sh, reads the report, keeps ALL state here, alerts, and pings
# that rig's Healthchecks URL only when every check (including "reach") is OK.
# A rig that cannot be reached is red: no ping. Nothing is installed or written on rigs.
#
# Config dir (default ~/.config/rig-watch, override RW_PULL_DIR):
#   pull.conf          RW_RIGS="rigA rigB"  RW_SSH_KEY=  RW_SSH_JUMP=  RW_SSH_USER=  RW_SSH_TIMEOUT=
#   rigs/<rig>.conf    RW_SSH_HOST=... plus the rig-watch.conf keys (units, thresholds, PG, ...)
#   hc-<rig>.url       Healthchecks ping URL, one line, mode 600   (SECRET)
#   ntfy.url           optional ntfy topic URL, mode 600           (SECRET)
# State (default ~/.local/state/rig-watch, override RW_PULL_STATE): <rig>/{cs.kv,as.kv,log}.
# Secret files with group/other access are ignored (fail closed: no ping) and reported.
# URLs are never printed or logged; curl gets them on stdin.
#
# Usage: pull.sh [-n|--dry-run] [-v] [rig ...]     (-n: ssh and report only, no ping, no ntfy, no state)
# Exit: 0 all rigs green, 1 any rig red/unknown, 3 config error.
# shellcheck disable=SC2153,SC2015
# shellcheck source-path=SCRIPTDIR
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RIG_WATCH_LIB=1
# shellcheck source=rig-watch.sh
. "$HERE/rig-watch.sh"

DIR="${RW_PULL_DIR:-$HOME/.config/rig-watch}"
PSTATE="${RW_PULL_STATE:-$HOME/.local/state/rig-watch}"
SCRIPT="${RW_SCRIPT:-$HERE/rig-watch.sh}"

file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null; }
# secret_file <path> -> prints the first line; returns 1 (and warns, naming the path only)
# when absent/empty/too open.
secret_file() {
  local m
  [ -r "$1" ] || return 1
  m="$(file_mode "$1")"
  if [ -z "$m" ] || [ $((8#$m & 8#077)) -ne 0 ]; then
    echo "WARN $1 has mode ${m:-?}, must be 600: ignored" >&2; return 2
  fi
  head -n 1 "$1"
}

pull_one() { # rig -> sets RIG_GREEN (1/0)
  local rig="$1" rconf="$DIR/rigs/$1.conf" d="$PSTATE/$1" host user jump key tmo pairs b64 rc=0 out err report reason state_ok=0 line hc k
  local -a sshopt
  RIG_GREEN=0
  [ -r "$rconf" ] || { echo "rig $rig: no config $rconf" >&2; return 3; }
  host="$(conf_pairs "$rconf" | sed -n 's/^RW_SSH_HOST=//p' | head -n 1)"
  user="$(conf_pairs "$rconf" | sed -n 's/^RW_SSH_USER=//p' | head -n 1)"; user="${user:-${RW_SSH_USER:-}}"
  jump="$(conf_pairs "$rconf" | sed -n 's/^RW_SSH_JUMP=//p' | head -n 1)"; jump="${jump:-${RW_SSH_JUMP:-}}"
  key="${RW_SSH_KEY:-$HOME/.ssh/rig-watch_ed25519}"; tmo="${RW_SSH_TIMEOUT:-90}"
  [ -n "$host" ] && [ -n "$user" ] || { echo "rig $rig: RW_SSH_HOST/RW_SSH_USER missing" >&2; return 3; }
  [ "$DRY" = 1 ] || { mkdir -p "$d" && chmod 700 "$d"; }
  AS=(); CS=(); as_load "$d/as.kv"; cs_load "$d/cs.kv"
  RW_LOG="$d/log"; RW_LABEL="$rig"; NOW="$(now_epoch)"
  [ "$DRY" = 1 ] && RW_LOG=""

  pairs="$(conf_pairs "$rconf" | grep -Ev '^(RW_SSH_|RW_HC_|RW_PG_AUTORESTART|RW_PG_CTL|RW_PG_DATA|RW_PSQL|RW_MODE|RW_STATE_DIR|RW_LOG|RW_PROC|RW_NOW)')"
  RW_PG_DSN="$(conf_pairs "$rconf" | sed -n 's/^RW_PG_DSN=//p' | head -n 1)" # only so redact knows it
  pairs+=$'\n'"RW_LABEL=$rig"
  for k in "${!CS[@]}"; do pairs+=$'\n'"RW_CS_$k=${CS[$k]}"; done
  b64="$(printf '%s\n' "$pairs" | base64 | tr -d '\n')"

  sshopt=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=15 -o ServerAliveInterval=10 -o ServerAliveCountMax=3)
  [ -n "$jump" ] && sshopt+=(-J "$jump")
  out="$(mktemp "${TMPDIR:-/tmp}/rwpull.XXXXXX")"; err="$(mktemp "${TMPDIR:-/tmp}/rwpull.XXXXXX")"
  rw_to "$tmo" ssh "${sshopt[@]}" "$user@$host" "rig-watch $b64" <"$SCRIPT" >"$out" 2>"$err"; rc=$?
  b64=""

  if { [ "$rc" -eq 0 ] || [ "$rc" -eq 1 ] || [ "$rc" -eq 2 ]; } && grep -q '^SUMMARY ' "$out"; then
    state_ok=1
    report="$(grep -E '^(CHECK|EVENT) ' "$out")"$'\n'"CHECK reach OK ssh ok"
    CS=(); while IFS= read -r line; do
      [[ $line == "STATE "* ]] || continue; line="${line#STATE }"; CS["${line%%=*}"]="${line#*=}"
    done <"$out"
  else
    case "$rc" in
      255) reason="ssh failed (rig unreachable or key refused)" ;;
      124) reason="ssh timed out after ${tmo}s" ;;
      126) reason="forced command refused the request (script hash not approved or bad config)" ;;
      3) reason="rig-watch config error on rig" ;;
      *) reason="ssh/rig-watch rc=$rc, no complete report" ;;
    esac
    reason+=": $(head -n 1 "$err")"
    report="CHECK reach FAIL $(redact "$reason")"
  fi
  rm -f "$out" "$err"

  NOTIFY_URL="$(secret_file "$DIR/ntfy.url")"; NOTIFY_URL="${NOTIFY_URL:-}"
  RW_NOTIFY_OPTIONAL=1
  rw_alert_stage "$report"
  [ "$state_ok" = 1 ] && cs_save "$d/cs.kv"
  as_save "$d/as.kv"
  RIG_GREEN="$ALL_GREEN"
  if [ "$RIG_GREEN" = 1 ]; then
    hc="$(secret_file "$DIR/hc-$rig.url")"; rc=$?
    if [ -n "$hc" ]; then HEARTBEAT_URL="$hc" rw_heartbeat "$hc"
    elif [ "$rc" -ne 2 ]; then echo "WARN rig $rig: no Healthchecks URL file $DIR/hc-$rig.url (nothing pinged)" >&2; fi
    unset hc
  fi
  grep -E '^CHECK .* (FAIL|UNKNOWN) ' <<<"$report" | sed "s/^/rig $rig: /"
  [ "$RIG_GREEN" = 1 ] && [ "$VERBOSE" = 1 ] && echo "rig $rig: green"
  return 0
}

main() {
  local rigs=() any_red=0 rig lock
  while [ $# -gt 0 ]; do
    case "$1" in
      -n|--dry-run) DRY=1 ;;
      -v) VERBOSE=1 ;;
      -h|--help) sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; return 0 ;;
      -*) echo "pull.sh: unknown option $1" >&2; return 3 ;;
      *) rigs+=("$1") ;;
    esac
    shift
  done
  load_conf "$DIR/pull.conf"
  [ "${#rigs[@]}" -gt 0 ] || read -r -a rigs <<<"${RW_RIGS:-}"
  [ "${#rigs[@]}" -gt 0 ] || { echo "pull.sh: no rigs (RW_RIGS in $DIR/pull.conf)" >&2; return 3; }
  have ssh || { echo "pull.sh: ssh missing" >&2; return 3; }
  RW_MODE=pull; RW_SELFTEST="${RW_SELFTEST:-off}"; RW_ALERT_INTERVAL="${RW_ALERT_INTERVAL:-3600}"
  RW_PG_DSN=""; HEARTBEAT_URL=""
  if [ "$DRY" = 0 ]; then
    mkdir -p "$PSTATE" && chmod 700 "$PSTATE"
    lock="$PSTATE/lock"
    if ! mkdir "$lock" 2>/dev/null; then
      if kill -0 "$(cat "$lock/pid" 2>/dev/null)" 2>/dev/null; then echo "pull.sh: another run is active, skipping" >&2; return 0; fi
      rm -rf "$lock"; mkdir "$lock" || return 3
    fi
    echo $$ >"$lock/pid"; trap 'rm -rf "$lock"' EXIT
  fi
  for rig in "${rigs[@]}"; do
    [[ $rig =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "pull.sh: bad rig name" >&2; return 3; }
    pull_one "$rig"; [ "${RIG_GREEN:-0}" = 1 ] || any_red=1
  done
  return "$any_red"
}
main "$@"
