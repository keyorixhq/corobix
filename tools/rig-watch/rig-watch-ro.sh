#!/bin/bash
# rig-watch-ro.sh — forced command for the pull key (runs ON the rig, installed by a human).
#
# authorized_keys line (see docs/RIG-WATCH.md; the key is dedicated and has no other use):
#   command="/home/andrei/.rig-watch/bin/rig-watch-ro.sh",restrict ssh-ed25519 AAAA... rig-watch@pve01
#
# pve01 runs:  ssh ... "rig-watch <base64 of KEY=VALUE lines>" < rig-watch.sh
# This wrapper only runs a script whose sha256 is listed in ~/.rig-watch/allowed.sha256
# (one hash per line, approved by a human), so the key cannot run anything else.
# Config keys are matched against a whitelist (thresholds, unit names, check state);
# nothing is eval'd or sourced from the payload. Rig-local settings (psql path, ...) live
# in ~/.rig-watch/ro.env and are applied last. The script runs with RW_MODE=pull:
# it writes no files, sends nothing and never restarts anything.
#
# Env for tests: RW_ALLOW_FILE, RW_RO_ENV.
set -u
umask 077
ALLOW="${RW_ALLOW_FILE:-$HOME/.rig-watch/allowed.sha256}"
ROENV="${RW_RO_ENV:-$HOME/.rig-watch/ro.env}"
deny() { echo "rig-watch-ro: refused: $*" >&2; exit 126; }

cmd="${SSH_ORIGINAL_COMMAND:-}"
[[ $cmd =~ ^rig-watch(\ [A-Za-z0-9+/=]*)?$ ]] || deny "command not allowed"
payload="${cmd#rig-watch}"; payload="${payload# }"

T="$(mktemp -d "${TMPDIR:-/tmp}/rigwatch-ro.XXXXXX")" || deny "no temp dir"
trap 'rm -rf "$T"' EXIT
head -c 1048576 >"$T/script"

if command -v sha256sum >/dev/null 2>&1; then sum="$(sha256sum "$T/script")"; else sum="$(shasum -a 256 "$T/script")"; fi
sum="${sum%% *}"
[ -r "$ALLOW" ] || deny "no allowlist $ALLOW"
grep -qx "$sum" "$ALLOW" || deny "script sha256 not approved"

KEYS='^RW_(UNITS|RUNNER_UNITS|SCOPE|RESTARTS_MAX|SLICE_SECS|SLICE_HARD_SECS|PROGRESS_MULT|JOURNAL_LINES|FASTEXIT_[A-Z_]+|PG_(DSN|HOST|PORT|USER|DB|LOG|FATAL_MAX)|DISK_[A-Z_]+|SHM_PCT|MEM_MIN_MB|OOM_MAX|LOAD_FACTOR|GIT_(DIR|REMOTE|BRANCH|MAX_AGE_H|TIMEOUT)|REBOOT_DELAY_SECS|CHECK_[A-Z]+|LABEL|CS_[A-Z0-9_]+)$'
VALUE='^[A-Za-z0-9 _./:@%+,=?&#~-]*$'

apply() { # KEY=VALUE lines on stdin
  local line k v
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    k="${line%%=*}"; v="${line#*=}"
    [[ $k =~ $KEYS ]] || deny "config key not allowed: ${k:0:40}"
    [[ $v =~ $VALUE ]] || deny "config value for $k has forbidden characters"
    export "$k=$v"
  done
}
if [ -n "$payload" ]; then
  if decoded="$(printf '%s' "$payload" | base64 -d 2>/dev/null)" || decoded="$(printf '%s' "$payload" | base64 -D 2>/dev/null)"; then :; else deny "payload is not base64"; fi
  apply <<<"$decoded"
fi
if [ -r "$ROENV" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    [[ $line =~ ^(RW_[A-Z0-9_]+)=(.*)$ ]] && export "${BASH_REMATCH[1]}=${BASH_REMATCH[2]}"
  done <"$ROENV"
fi
export RW_MODE=pull
export PATH="${PATH:-/usr/bin:/bin}:$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
export RW_CONF=/dev/null
"$BASH" "$T/script" </dev/null
exit $?
