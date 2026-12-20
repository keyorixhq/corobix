#!/usr/bin/env bash
# Offline test of lib/replay_gosentry.py with a stub runner in place of golibafl. Runs no fuzzing and no network.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2' want '$3'"; fail=1; fi; }

# fake gosentry cache: two objectives of this run, one old file that must be ignored, one metadata dot-file
cache="$tmp/cache/fuzz/example.test/pkg"
cdir="$cache/libafl/tree-abc/FuzzThing/crashes"
mkdir -p "$cdir"
printf 'old' >"$cdir/oldfile"
touch -t 202001010000 "$cdir/oldfile"
touch "$tmp/started"
sleep 1
printf 'crash-a' >"$cdir/aaaa"
printf 'quiet-b' >"$cdir/bbbb"
printf '{}' >"$cdir/.aaaa_1.metadata"

# stub runner: crashes with the expected text for the file whose content starts with "crash", exits 0 otherwise
cat >"$tmp/runner" <<'EOF'
#!/usr/bin/env bash
[ "$1" = run ] && [ "$2" = --input ] || exit 2
if head -c 5 "$3" | grep -q '^crash'; then
	echo "--- FAIL: FuzzThing (0.01s)"
	echo "    thing_fuzz_test.go:55: EXPECTED CLASS: value \"secret-from-input\""
	exit 134
fi
echo "Running: $3"
exit 0
EOF
chmod +x "$tmp/runner"

echo '{"found": true, "crash_expected_class": false}' >"$tmp/result.json"
python3 -I "$HERE/lib/replay_gosentry.py" --json "$tmp/result.json" --cache "$cache" --target FuzzThing \
	--since-file "$tmp/started" --runner "$tmp/runner" --expect-re 'EXPECTED CLASS' --out-dir "$tmp" >/dev/null

get() { python3 -I -c "import json,sys; d=json.load(open('$tmp/result.json')); print($1)"; }
check "old file ignored, dot-file skipped" "$(get "d['gosentry_replay']['files_found']")" "2"
check "both replayed" "$(get "d['gosentry_replay']['replayed']")" "2"
check "one crashed" "$(get "d['gosentry_replay']['crashed']")" "1"
check "one expected class" "$(get "d['gosentry_replay']['expected_class']")" "1"
check "replay verdict true" "$(get "d['crash_expected_class_replay']")" "True"
check "original field untouched" "$(get "d['crash_expected_class']")" "False"
check "site recorded" "$(get "[e['site'] for e in d['gosentry_replay']['entries'] if e['crashed']][0]")" "thing_fuzz_test.go:55"
check "no message or bytes in JSON" "$(grep -c 'secret-from-input\|crash-a' "$tmp/result.json" || true)" "0"
check "replay output kept in run dir" "$(ls "$tmp"/replay-*.out | wc -l | tr -d ' ')" "2"

# no runner: skipped, verdict false, no failure
echo '{"found": true}' >"$tmp/r2.json"
python3 -I "$HERE/lib/replay_gosentry.py" --json "$tmp/r2.json" --cache "$cache" --target FuzzThing \
	--since-file "$tmp/started" --runner "" --expect-re 'EXPECTED CLASS' --out-dir "$tmp" >/dev/null
check "missing runner is recorded" "$(python3 -I -c "import json; print(json.load(open('$tmp/r2.json'))['gosentry_replay']['status'])")" "skipped: runner not found (set GOSENTRY_RUNNER)"

[ "$fail" = 0 ] && echo "all ok"
exit "$fail"
