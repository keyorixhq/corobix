#!/usr/bin/env bash
# Offline test of the host-telemetry wiring in lib/common.sh (telemetry_init, telemetry_prefix) with a stub in place of
# crbx-fz. Runs no fuzzing and no network.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$HERE/lib/common.sh"
LOG_TAG="test"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2' want '$3'"; fail=1; fi; }

# stub recorder: logs its arguments, then runs the command after `--`
cat >"$tmp/crbx-fz" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$STUB_LOG"
while [ "$1" != "--" ]; do shift; done
shift
exec "$@"
EOF
chmod +x "$tmp/crbx-fz"
export STUB_LOG="$tmp/stub.log"

# 1. recorder found, price given
MATRIX_RECORD=1 CRBX_FZ="$tmp/crbx-fz" MD_PRICE_PER_HOUR=0.321 telemetry_init 2>/dev/null
telemetry_prefix "$tmp/out/c1__native__s1"
check "prefix has recorder" "${TEL_CMD[0]}" "$tmp/crbx-fz"
check "price passed" "$(printf '%s ' "${TEL_CMD[@]}" | grep -o -- '-price-per-hour [0-9.]*')" "-price-per-hour 0.321"
${TEL_CMD[@]+"${TEL_CMD[@]}"} echo hello >"$tmp/o1"
check "command still runs" "$(cat "$tmp/o1")" "hello"
check "recorder saw the out dir" "$(grep -c "out $tmp/out/c1__native__s1 " "$STUB_LOG")" "1"

# 2. switched off
MATRIX_RECORD=0 CRBX_FZ="$tmp/crbx-fz" telemetry_init 2>/dev/null
telemetry_prefix "$tmp/out/x"
check "off: empty prefix" "${#TEL_CMD[@]}" "0"

# 3. recorder missing
MATRIX_RECORD=1 CRBX_FZ="$tmp/none" PATH="/usr/bin:/bin" telemetry_init 2>/dev/null
telemetry_prefix "$tmp/out/y"
check "missing: empty prefix" "${#TEL_CMD[@]}" "0"

# 4. no price known: the recorder gets 0 (unrecorded), never a made-up number
MATRIX_RECORD=1 CRBX_FZ="$tmp/crbx-fz" MD_PRICE_PER_HOUR="" MD_HOST_ID="no-such-host" telemetry_init 2>/dev/null
telemetry_prefix "$tmp/out/z"
check "no price: 0" "$(printf '%s ' "${TEL_CMD[@]}" | grep -o -- '-price-per-hour [0-9.]*')" "-price-per-hour 0"

# 5. price from prices.tsv by host id
MATRIX_RECORD=1 CRBX_FZ="$tmp/crbx-fz" MD_PRICE_PER_HOUR="" MD_HOST_ID="EM-B212X-SSD" telemetry_init 2>/dev/null
telemetry_prefix "$tmp/out/w"
check "price from prices.tsv" "$(printf '%s ' "${TEL_CMD[@]}" | grep -o -- '-price-per-hour [0-9.]*')" "-price-per-hour 0.321"

[ "$fail" -eq 0 ] && echo "all telemetry wiring checks passed"
exit "$fail"
