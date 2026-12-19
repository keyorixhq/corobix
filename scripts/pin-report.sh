#!/usr/bin/env bash
# pin-report.sh — one-screen report of pin drift for the harness library modules.
#
# For every direct dependency of targets/libs and targets/libs-extra prints
# the pinned version and the newest version `go list -m -u` knows about, then
# runs scripts/check-shared-pins.sh and prints its verdict. Read-only: it
# never edits go.mod, go.sum or the allowlist.
#
# A step that cannot be completed is an ERROR line and a non-zero exit. A
# failed `go list` (no network, proxy down, broken go.mod) is never reported
# as "up to date".
#
# Usage: scripts/pin-report.sh [MODULE_DIR ...]
#   default MODULE_DIR list: targets/libs targets/libs-extra
#   PIN_REPORT_GO=<cmd>         go binary to use (default "go"); tests point it
#                               at a stub to simulate a failing `go list`
#   PIN_REPORT_GUARD_ROOT=<dir> ROOT handed to the guard (default "targets"; tests)
#   KEYORIX_GOMOD_FILE / KEYORIX_REPO_URL   passed through to the guard
# Output lines (tab-separated after the tag):
#   CURRENT <module-dir> <module> <version>
#   NEWER   <module-dir> <module> <pinned> -> <latest>
#   ERROR   <what failed and why>
#   GUARD   OK | FAIL (exit N) | ERROR (exit N)
# Exit: 0 = everything current and guard green · 1 = newer versions and/or
# guard drift · 2 = at least one step could not run (ERROR line)
# Bash 3.2 compatible (macOS /bin/bash): no associative arrays, no mapfile.
set -u

GO="${PIN_REPORT_GO:-go}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"

if [ "$#" -gt 0 ]; then
	DIRS="$*"
else
	DIRS="targets/libs targets/libs-extra"
fi

newer=0
errors=0

cd "$REPO" || { echo "ERROR	cannot cd to $REPO"; exit 2; }

for dir in $DIRS; do
	if [ ! -f "$dir/go.mod" ]; then
		echo "ERROR	$dir: no go.mod"
		errors=$((errors + 1))
		continue
	fi
	errf="${TMPDIR:-/tmp}/pin-report-err.$$"
	out="$(cd "$dir" && "$GO" list -m -u -f '{{if and (not .Main) (not .Indirect)}}{{.Path}} {{.Version}} {{with .Update}}{{.Version}}{{end}}{{end}}' all 2>"$errf")"
	rc=$?
	if [ "$rc" -ne 0 ]; then
		first="$(grep -v '^$' "$errf" | grep -v '^_kxp_once' | head -n 1)"
		rm -f "$errf"
		echo "ERROR	$dir: go list -m -u failed (exit $rc): $first"
		errors=$((errors + 1))
		continue
	fi
	rm -f "$errf"
	listed=0
	while read -r mod ver upd; do
		[ -z "$mod" ] && continue
		listed=$((listed + 1))
		if [ -n "$upd" ] && [ "$upd" != "$ver" ]; then
			echo "NEWER	$dir	$mod	$ver -> $upd"
			newer=$((newer + 1))
		else
			echo "CURRENT	$dir	$mod	$ver"
		fi
	done <<EOF
$out
EOF
	if [ "$listed" -eq 0 ]; then
		echo "ERROR	$dir: go list returned no direct dependencies (empty output is not a pass)"
		errors=$((errors + 1))
	fi
done

guard_bad=0
"$HERE/check-shared-pins.sh" "${PIN_REPORT_GUARD_ROOT:-targets}" >"${TMPDIR:-/tmp}/pin-report-guard.$$" 2>&1
grc=$?
case "$grc" in
0) echo "GUARD	OK" ;;
1)
	echo "GUARD	FAIL (exit 1)"
	awk '/^== /{d=$2} /^  FAIL /{sub(/^  /,""); print "\t" d ": " $0}' "${TMPDIR:-/tmp}/pin-report-guard.$$"
	guard_bad=1
	;;
*)
	echo "ERROR	check-shared-pins.sh could not run (exit $grc): $(grep -v '^$' "${TMPDIR:-/tmp}/pin-report-guard.$$" | tail -n 1)"
	echo "GUARD	ERROR (exit $grc)"
	errors=$((errors + 1))
	;;
esac
rm -f "${TMPDIR:-/tmp}/pin-report-guard.$$"

echo "SUMMARY	newer=$newer guard_fail=$guard_bad errors=$errors"
[ "$errors" -gt 0 ] && exit 2
[ "$newer" -gt 0 ] || [ "$guard_bad" -gt 0 ] && exit 1
exit 0
