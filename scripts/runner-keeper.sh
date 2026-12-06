#!/usr/bin/env bash
# runner-keeper.sh [ensure|ensure-repo <repo>|health] — runs on fz-orch. The orchestrator is the
# mentor of the fz-runner VM: it decides what the runner must have, the runner only executes.
#   ensure            for every line of the config: lane checkout = the commit the rig is building
#                     (HEAD of ~/lane/<repo> on the rig), main checkout = current origin/main; then health
#   ensure-repo <repo>  lane + main of one repo only, no health (crasher-process calls this before every replay)
#   health            runner health only
# The runner has no credentials and no git: it downloads the public tarball itself (see the remote script).
# Prints "ok ..." / "warn: ..." / "fya: ..." lines; exit 1 when any line starts with "fya:".
# SC2015: "A && B || C" below is "if A and B fail, report", intended.
# shellcheck disable=SC2015,SC2329 # SC2329: the functions below are called indirectly (run_say, each_conf_line)
set -uo pipefail

SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RK_CONF=${RK_CONF:-$SELF_DIR/deploy/fz/runner-keeper.conf}
RK_REMOTE=${RK_REMOTE:-$SELF_DIR/scripts/runner-keeper-remote.sh}
RK_RUNNER=${RK_RUNNER:-fz-runner}
RK_SSH=${RK_SSH:-ssh}
RK_GIT=${RK_GIT:-git}
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=yes)

rc=0
say() { printf '%s\n' "$*"; case "$*" in fya:*) rc=1 ;; esac; }
runner() { "$RK_SSH" "${SSH_OPTS[@]}" "$RK_RUNNER" "bash -s -- $(printf '%q ' "$@")" < "$RK_REMOTE"; }
# run_say <cmd...>: run it, print each output line through say, and fail on a non-zero exit
run_say() {
  local out st l
  out=$("$@" 2>&1); st=$?
  while IFS= read -r l; do [ -z "$l" ] || say "$l"; done <<< "$out"
  [ "$st" -eq 0 ] || rc=1
}
rig() { local h=$1; shift; "$RK_SSH" "${SSH_OPTS[@]}" "$h" "$@" </dev/null; }

valid_sha() { [[ "$1" =~ ^[0-9a-f]{40}$ ]]; }

# rig_lane_sha <rig> <repo> -> the commit the rig is fuzzing
rig_lane_sha() { rig "$1" "git -C \"\$HOME/lane/$2\" rev-parse HEAD" 2>/dev/null | head -n1; }
# main_sha <owner/repo> -> tip of main on GitHub (public repos: no credentials needed)
main_sha() { "$RK_GIT" ls-remote "https://github.com/$1" refs/heads/main 2>/dev/null | cut -f1 | head -n1; }

ensure_line() {
  local righ=$1 repo=$2 gh=$3 maindir=$4 lanedir=$5 s
  s=$(main_sha "$gh"); valid_sha "$s" || { say "fya: cannot read origin/main of $gh"; return; }
  run_say runner tree "$maindir" "$gh" "$s"
  s=$(rig_lane_sha "$righ" "$repo"); valid_sha "$s" || { say "fya: cannot read the lane commit of $repo on $righ"; return; }
  run_say runner tree "$lanedir" "$gh" "$s"
}

each_conf_line() {
  local fn=$1 want=${2:-}
  while read -r righ repo gh maindir lanedir _; do
    case "$righ" in ''|\#*) continue ;; esac
    [ -z "$want" ] || [ "$want" = "$repo" ] || continue
    "$fn" "$righ" "$repo" "$gh" "$maindir" "$lanedir"
  done < "$RK_CONF"
}

cmd=${1:-ensure}
case "$cmd" in
  ensure) each_conf_line ensure_line; run_say runner health ;;
  ensure-repo) [ $# -eq 2 ] || { echo "usage: $0 ensure-repo <repo>" >&2; exit 64; }; each_conf_line ensure_line "$2" ;;
  health) run_say runner health ;;
  *) echo "usage: $0 [ensure|ensure-repo <repo>|health]" >&2; exit 64 ;;
esac
exit "$rc"
