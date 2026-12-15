#!/usr/bin/env bash
# pick-fuzz-target.sh <worktree> <FuzzFunc> [hint] — print the _test.go file that defines the fuzz target <FuzzFunc>.
# Why: the same function name can exist in several packages (keyorix has three FuzzParse, one of them an empty stub
# `func FuzzParse(f *testing.F) {}`). Taking the first file `grep -rl` finds replayed the input in the wrong package: the
# subtest never ran, the exit code was 0 and fz-unverified read it as ERROR three runs in a row (2026-12-15).
# Choice: only files whose function really calls f.Fuzz( (a stub is skipped); several left -> the one whose package
# mentions the hint (the quarantine signature, e.g. "guard.go_secrettemplate.parse_exceeded" -> "secrettemplate.parse");
# still several -> the first in sorted order, and a warning on stderr. Exit 1: no such function, 64: bad usage.
set -uo pipefail
[ $# -ge 2 ] || { echo "usage: $0 <worktree> <FuzzFunc> [hint]" >&2; exit 64; }
WT=$1; FN=$2; HINT=${3:--}
[[ "$FN" =~ ^Fuzz[A-Za-z0-9_]{0,80}$ ]] || { echo "bad function name" >&2; exit 64; }
[ -d "$WT" ] || { echo "no worktree" >&2; exit 64; }

all=$(grep -rl --include='*_test.go' "^func $FN(" "$WT" 2>/dev/null | LC_ALL=C sort)
[ -n "$all" ] || exit 1

real=""
while IFS= read -r f; do
  # in the function (starts at column 0, ends at the first "}" at column 0) a call of f.Fuzz( ; a one-line {} body is a stub
  if awk -v fn="$FN" '
      index($0, "func " fn "(") == 1 { i = ($0 !~ /\{[ \t]*\}[ \t]*$/) }
      i && /\.Fuzz\(/ { ok = 1; exit }
      i && /^}/ { i = 0 }
      END { exit ok ? 0 : 1 }' "$f"; then
    real="$real$f"$'\n'
  fi
done <<<"$all"
[ -n "$real" ] || real="$all"$'\n'     # no file with a visible f.Fuzz: keep the old behaviour (first) rather than fail
n=$(printf '%s' "$real" | grep -c .)

pick=$(printf '%s' "$real" | head -n1)
if [ "$n" -gt 1 ]; then
  label=""
  if [ "$HINT" != "-" ]; then
    label=$(printf '%s' "$HINT" | sed -E 's/^[A-Za-z0-9_]+\.go_//; s/_(exceeded|hang|timeout|stuck)$//')
  fi
  found=""
  if [ -n "$label" ] && [ "$label" != "-" ]; then
    while IFS= read -r f; do
      [ -n "$f" ] || continue
      if grep -qsF -- "$label" "$(dirname "$f")"/*.go; then found=$f; break; fi
    done <<<"$real"
  fi
  if [ -n "$found" ]; then pick=$found
  else echo "pick-fuzz-target: $FN is a fuzz target in $n packages and no hint matched; using $pick" >&2; fi
fi
printf '%s\n' "$pick"
