#!/usr/bin/env bash
# Shared helpers for the ailayer-pilot scripts. Source it; do not run it.
#
# Every script prints what it starts, what it skips and why, and what it
# wrote, on stderr (stdout stays clean for data). The same lines are
# appended to $AILAYER_SCRATCH/ailayer-pilot.log.

set -euo pipefail

TOOLS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PILOT_DIR="$(cd "$TOOLS_DIR/.." && pwd)"
REPO_ROOT="$(cd "$PILOT_DIR/../.." && pwd)"
AILAYER_SCRATCH="${AILAYER_SCRATCH:-$REPO_ROOT/.scratch}"
mkdir -p "$AILAYER_SCRATCH"

# Retro-discovery cutoff: only advisories published after this date are kept
# (model knowledge cutoff, to avoid contamination).
CUTOFF="${AILAYER_CUTOFF:-2026-06-30}"

say() {
  local line
  line="$(date -u +%FT%TZ) $(basename "$0"): $*"
  printf '%s\n' "$line" >&2
  printf '%s\n' "$line" >>"$AILAYER_SCRATCH/ailayer-pilot.log" 2>/dev/null || true
}

die() { say "ERROR: $*"; exit 1; }

# lib_meta <library>: sets LIB_DIR, MODULE, UPSTREAM_URL.
lib_meta() {
  case "$1" in
    kin-openapi)
      MODULE="github.com/getkin/kin-openapi"
      UPSTREAM_URL="https://github.com/getkin/kin-openapi.git" ;;
    go-jose)
      MODULE="github.com/go-jose/go-jose/v4"
      UPSTREAM_URL="https://github.com/go-jose/go-jose.git" ;;
    *) die "unknown library '$1' (expected kin-openapi or go-jose)" ;;
  esac
  LIB_DIR="$PILOT_DIR/$1"
}

# ensure_bare <library>: a bare mirror of the upstream repo under the scratch
# dir. A bare repo is used because a plain clone cannot write .git/config in
# the sandbox; it works the same on a normal machine.
ensure_bare() {
  lib_meta "$1"
  BARE="$AILAYER_SCRATCH/upstream/$1.git"
  if [ ! -d "$BARE" ]; then
    say "init bare mirror $BARE"
    mkdir -p "$AILAYER_SCRATCH/upstream"
    git init --bare --quiet --template= "$BARE"
  fi
  say "fetching $UPSTREAM_URL (heads+tags) into $BARE"
  git --git-dir="$BARE" fetch --quiet "$UPSTREAM_URL" \
    '+refs/heads/*:refs/heads/*' '+refs/tags/*:refs/tags/*'
  say "fetch done"
}
