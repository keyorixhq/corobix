#!/usr/bin/env bash
# crasher-replay.sh <worktree> <FuzzFunc> <crasher-file> — replay ONE Go fuzz reproducer, 3x, in
# an existing checkout, and print ONE tab-separated line:
#     <VERDICT> <fails>/<runs> <pkg-dir relative to worktree> <skips> <first failure line>
# VERDICT: FAIL (all runs failed) | FLAKY (some) | PASS (none failed, no test skipped) |
#          SKIP (none failed but a test was skipped: nothing was verified) | NO_TARGET | NOT_GOFUZZ |
#          ERROR (the test did not run: build/setup failure, missing tool, timeout — never a reproduction)
# Why SKIP exists: a Postgres-backed fuzz test skips without a superuser DSN and `go test` still
# exits 0, so "rc 0" alone reads as a pass (2026-12-03: FuzzStorageIfaceDifferential).
# Runs on the replay host (shipped over ssh stdin by crasher-process.sh), never on the fuzz rig.
# Env: CR_PG_DSN_FILE  file holding a Postgres DSN exported as KEYORIX_TEST_PG_DSN (optional)
#      CR_RUNS         number of runs (default 3)
# SC2015: "A && B || C" below is "if A and B fail, report and return", intended.
# shellcheck disable=SC2015
set -uo pipefail

[ $# -eq 3 ] || { echo "usage: $0 <worktree> <FuzzFunc> <crasher-file>" >&2; exit 64; }
WT=$1; FN=$2; F=$3
[[ "$FN" =~ ^Fuzz[A-Za-z0-9_]{0,80}$ ]] || { echo "bad function name" >&2; exit 64; }
[ -d "$WT" ] && [ -f "$F" ] || { echo "no worktree or crasher file" >&2; exit 64; }
RUNS=${CR_RUNS:-3}
export GOFLAGS='' GOTOOLCHAIN=local
if [ -n "${CR_PG_DSN_FILE:-}" ] && [ -r "$CR_PG_DSN_FILE" ]; then KEYORIX_TEST_PG_DSN=$(cat "$CR_PG_DSN_FILE"); export KEYORIX_TEST_PG_DSN; fi

out() { printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5"; }

head -n1 "$F" | grep -q '^go test fuzz v1' || { out NOT_GOFUZZ 0/0 - 0 -; exit 0; }
# the same name can be a fuzz target in several packages: pick-fuzz-target.sh skips stubs; without it the first match (old behaviour)
PICK="$(dirname "${BASH_SOURCE[0]}")/pick-fuzz-target.sh"
if [ -f "$PICK" ]; then t=$(bash "$PICK" "$WT" "$FN")
else t=$(grep -rl --include='*_test.go' "^func $FN(" "$WT" 2>/dev/null | head -n1); fi
[ -n "$t" ] || { out NO_TARGET 0/0 - 0 -; exit 0; }
d=$(dirname "$t"); rel=${d#"$WT"/}
mod=$d; while [ ! -f "$mod/go.mod" ] && [ "$mod" != "$WT" ]; do mod=$(dirname "$mod"); done
[ "$mod" = "$WT" ] || export GOWORK=off     # nested module (e.g. migrate/): the workspace does not contain it

name="rp_$(basename "$F")"
dest="$d/testdata/fuzz/$FN"
mkdir -p "$dest" && cp "$F" "$dest/$name" || { out NO_TARGET 0/0 - 0 -; exit 0; }
trap 'rm -f "$dest/$name"' EXIT

TO=""; command -v timeout >/dev/null 2>&1 && TO="timeout 300"; [ -n "$TO" ] || { command -v gtimeout >/dev/null 2>&1 && TO="gtimeout 300"; }
fails=0; skips=0; errs=0; first=-
tmp=$(mktemp)
for _ in $(seq 1 "$RUNS"); do
  # shellcheck disable=SC2086 # $TO is "timeout 300" or empty on purpose
  ( cd "$d" && $TO go test -v -run "^$FN\$/^$name\$" -count=1 . ) > "$tmp" 2>&1; rc=$?
  # a non-zero exit is a reproduction only when the test itself failed: a build/setup failure,
  # a missing tool (127) or a timeout (124) says nothing about the bug
  if [ "$rc" -ne 0 ] && { grep -qE '\[(build|setup) failed\]' "$tmp" || ! grep -qE '^(--- FAIL|panic:|fatal error)' "$tmp"; }; then
    errs=$((errs + 1)); continue
  fi
  if [ "$rc" -ne 0 ]; then
    fails=$((fails + 1))
    [ "$first" != "-" ] || first=$( { grep -m1 -E '_test\.go:[0-9]+:|^panic:|^fatal error' "$tmp" || grep -m1 -- '--- FAIL' "$tmp"; } | cut -c1-220 | tr '\t' ' ')
    [ -n "$first" ] || first=-
  fi
  skips=$((skips + $(grep -cE '^\s*--- SKIP' "$tmp")))
done
rm -f "$tmp"

if [ "$errs" -gt 0 ] && [ "$fails" -eq 0 ]; then v=ERROR
elif [ "$fails" -eq "$RUNS" ]; then v=FAIL
elif [ "$fails" -gt 0 ]; then v=FLAKY
elif [ "$skips" -gt 0 ]; then v=SKIP
else v=PASS; fi
out "$v" "$fails/$RUNS" "$rel" "$skips" "$first"
