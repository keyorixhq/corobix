#!/usr/bin/env bash
# Offline test of the price wiring: price-lookup.sh and md_record_self, with a stub in place of crbx-fz. Runs no
# measurement step and needs no server. Usage: scripts/measurement-day/test-price-wiring.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/md-price.XXXXXX")"
fail=0
check() { # name want got
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want '$2' got '$3'"; fail=1; fi
}

check "known host"        "0.321" "$("$here/price-lookup.sh" em-b212x-ssd 2>/dev/null)"
check "unrecorded host"   ""      "$("$here/price-lookup.sh" pve01 2>/dev/null || true)"
check "missing host"      ""      "$("$here/price-lookup.sh" no-such-host 2>/dev/null || true)"

# A stub that prints how it was called, and a step that sources env.sh the way the real ones do.
cat > "$work/stub-fz" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*"
STUB
chmod +x "$work/stub-fz"
cat > "$work/step.sh" <<STEP
source "$here/env.sh"
md_record_self "\$@"
echo "not reached: md_record_self execs the recorder"
STEP
run_step() { env -i PATH="$PATH" HOME="$work" MD_ROOT="$work/md" MD_RES="$work/res" CRBX_FZ="$work/stub-fz" "$@" bash "$work/step.sh"; }

got="$(run_step MD_HOST_ID=EM-B212X-SSD | grep -o -- '-price-per-hour [0-9.]*')"
check "price passed for a priced host"   "-price-per-hour 0.321" "$got"
got="$(run_step MD_HOST_ID=pve01 | grep -o -- '-price-per-hour [0-9.]*')"
check "0 (no price) for pve01"           "-price-per-hour 0" "$got"
got="$(run_step MD_HOST_ID=EM-B212X-SSD MD_PRICE_PER_HOUR=0.5 | grep -o -- '-price-per-hour [0-9.]*')"
check "an explicit price wins"           "-price-per-hour 0.5" "$got"
if grep -q "no price for this host" "$work/res/day.log"; then echo "ok   the missing price is logged"; else echo "FAIL the missing price is not in day.log"; fail=1; fi
rm -f "$work"/stub-fz "$work"/step.sh
exit "$fail"
