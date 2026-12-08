#!/usr/bin/env bash
# runner-keeper-remote.sh <cmd> [args] — runs ON fz-runner as the unprivileged user, shipped over ssh
# stdin by runner-keeper.sh. Holds no credentials: public sources come from codeload.github.com
# through the egress allowlist proxy.
#   tree <dir> <owner/repo> <sha>   make <dir> an exact copy of that commit (no-op if already there)
#   health                          one line per check: "ok ..." or "fya: ..."
# SC2015: "A && B || C" below is "if A and B fail, report", intended.
# shellcheck disable=SC2015
set -uo pipefail

# shellcheck source=/dev/null
[ -f /etc/profile.d/fz-egress.sh ] && . /etc/profile.d/fz-egress.sh
PROXY=${RK_PROXY:-${HTTPS_PROXY:?set RK_PROXY, or HTTPS_PROXY via /etc/profile.d/fz-egress.sh}}
export HTTPS_PROXY=$PROXY https_proxy=$PROXY GOTOOLCHAIN=local GOFLAGS='' GOPROXY=https://proxy.golang.org
BASE=$HOME/fu
LOCK=$HOME/.fz-tree.lock     # replay holds it shared while it runs; a tree swap takes it exclusive

[ $# -ge 1 ] || { echo "usage: $0 tree <dir> <owner/repo> <sha> | health" >&2; exit 64; }
cmd=$1; shift

case $cmd in
tree)
  [ $# -eq 3 ] || { echo "usage: tree <dir> <owner/repo> <sha>" >&2; exit 64; }
  dir=$1; repo=$2; sha=$3
  [[ "$dir" =~ ^$BASE/[A-Za-z0-9._-]+$ ]] || { echo "bad dir" >&2; exit 64; }
  [[ "$repo" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || { echo "bad repo" >&2; exit 64; }
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "bad sha" >&2; exit 64; }
  mkdir -p "$BASE"
  [ "$(cat "$dir/.fz-sha" 2>/dev/null)" = "$sha" ] && { echo "ok $dir already at ${sha:0:12}"; exit 0; }
  tmp=$(mktemp -d "$dir.new.XXXXXX") || { echo "fya: cannot create a staging dir next to $dir"; exit 1; }
  # shellcheck disable=SC2064 # expand now: the staging dir name is fixed for this run
  trap "rm -rf '$tmp'" EXIT
  curl -fsSL --retry 3 --retry-delay 5 -m 600 "https://codeload.github.com/$repo/tar.gz/$sha" | tar xz -C "$tmp" --strip-components=1 \
    && [ -n "$(ls -A "$tmp")" ] || { echo "fya: download of $repo@${sha:0:12} failed (proxy or GitHub?)"; exit 1; }
  # warm the module cache BEFORE any untrusted code runs, so replay itself needs no network
  [ -f "$tmp/go.mod" ] || { echo "fya: $repo@${sha:0:12} has no go.mod at the root"; exit 1; }
  ( cd "$tmp" && go mod download ) >/dev/null 2>&1 || echo "warn: go mod download failed for $repo@${sha:0:12} (replay may need the proxy)"
  echo "$sha" > "$tmp/.fz-sha"
  exec 9>"$LOCK"
  flock -x -w 900 9 || { echo "fya: a replay held the tree lock for 15 min; $dir not updated"; exit 1; }
  rm -rf "$dir.old"; [ ! -d "$dir" ] || mv "$dir" "$dir.old"
  mv "$tmp" "$dir" && rm -rf "$dir.old"
  trap - EXIT
  echo "ok $dir updated to ${sha:0:12}"
  ;;
health)
  rc=0
  use=$(df -P "$HOME" | awk 'NR==2 {gsub("%","",$5); print $5}')
  [ "${use:-100}" -lt "${RK_DISK_LIMIT_PCT:-85}" ] && echo "ok disk ${use}% used" || { echo "fya: runner disk ${use}% used"; rc=1; }
  echo "ok $(go version 2>&1)"
  dsn=$HOME/.fu_su_dsn
  if [ -r "$dsn" ] && psql "$(cat "$dsn")" -tAc 'select 1' >/dev/null 2>&1; then echo "ok postgres reachable"
  else echo "fya: postgres on the runner is not reachable with ~/.fu_su_dsn"; rc=1; fi
  cache=$(go env GOCACHE); gb=$(du -s --block-size=1G "$cache" 2>/dev/null | cut -f1); gb=${gb:-0}
  if [ "$gb" -gt "${RK_CACHE_LIMIT_GB:-30}" ]; then
    exec 9>"$LOCK"
    flock -x -w 60 9 && go clean -cache && echo "ok go build cache was ${gb}G, cleaned" || echo "warn: go build cache ${gb}G, not cleaned (replay running)"
  else echo "ok go build cache ${gb}G"; fi
  curl -fsSI -m 20 -o /dev/null https://codeload.github.com/ && echo "ok egress proxy reaches codeload.github.com" || { echo "fya: runner cannot reach codeload.github.com through the proxy"; rc=1; }
  exit "$rc"
  ;;
*) echo "unknown command $cmd" >&2; exit 64 ;;
esac
