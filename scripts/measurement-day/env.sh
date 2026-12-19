# shellcheck shell=bash
# Common settings for the measurement day. Sourced by every step. Runs ON the dedicated server only.
# Everything here is overridable from the environment.
set -euo pipefail
export MD_ROOT="${MD_ROOT:-/srv/md}"                  # work area on the server
export MD_RUN="${MD_RUN:-$(date -u +%Y%m%dT%H%M%SZ)}" # one id per day of measurements
export MD_RES="${MD_RES:-$MD_ROOT/results/$MD_RUN}"
export GO_VERSION="${GO_VERSION:-1.27.3}"             # same as the pd2 campaign
export PATH="/usr/local/go/bin:$PATH"
export GOCACHE="${GOCACHE:-$MD_ROOT/cache/default}" GOPATH="$MD_ROOT/gopath" TMPDIR="$MD_ROOT/tmp"   # module cache and temp files in RAM too
mkdir -p "$MD_ROOT" "$MD_RES" "$TMPDIR"

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$MD_RES/day.log"; }

# physical_cpus N [START]: comma list of N CPUs, one hardware thread per physical core,
# starting at the START-th core (default 0), socket 0 first (so up to 8 cores stay on one NUMA node on a 2-socket box). SMT siblings are never used, so "N cores" means N real cores.
physical_cpus() {
  local n="$1" start="${2:-0}"
  lscpu -p=CPU,CORE,SOCKET | grep -v '^#' | awk -F, '!seen[$2","$3]++' \
    | sort -t, -k3,3n -k2,2n | cut -d, -f1 \
    | sed -n "$((start+1)),$((start+n))p" | paste -sd, -
}

# md_record_self "$@": call right after sourcing this file. Re-executes the calling step under `crbx-fz record`, which samples the host
# (CPU busy, load, pressure, memory, disk, temperature) every MD_REC_INTERVAL (default 5s) into $MD_RES/telemetry/<step>-<time>/.
# Off with MD_RECORD=0; skipped when crbx-fz is missing (it says so in day.log); never nests (MD_IN_RECORD).
# MD_PRICE_PER_HOUR (EUR) lets the report show the cost of the step and writes cost.json next to its manifest. When it is not set,
# the price is looked up by host name (MD_HOST_ID, else `hostname -s`) in prices.tsv; a host with no price there records 0, which
# means "no price given" (the cost is then `unrecorded`, never 0). See docs/cost-ledger.md.
md_record_self() {
  [ "${MD_RECORD:-1}" = 0 ] && return 0
  [ -n "${MD_IN_RECORD:-}" ] && return 0
  local fz="${CRBX_FZ:-$MD_ROOT/crbx-fz}" step
  if [ ! -x "$fz" ]; then log "record: $fz not found, this step runs without host telemetry"; return 0; fi
  step="$(basename "$0" .sh)"
  if [ -z "${MD_PRICE_PER_HOUR:-}" ]; then
    if MD_PRICE_PER_HOUR="$("$(dirname "${BASH_SOURCE[0]}")/price-lookup.sh" 2>>"$MD_RES/day.log")"; then
      log "record: price $MD_PRICE_PER_HOUR EUR/h from prices.tsv for this host"
    else
      MD_PRICE_PER_HOUR=0
      log "record: no price for this host in prices.tsv, the cost of $step stays unrecorded"
    fi
  fi
  export MD_PRICE_PER_HOUR
  mkdir -p "$MD_RES/telemetry"
  export MD_IN_RECORD=1
  exec "$fz" record -out "$MD_RES/telemetry/$step-$(date -u +%H%M%S)" -interval "${MD_REC_INTERVAL:-5s}" \
    -price-per-hour "$MD_PRICE_PER_HOUR" -- bash "$0" "$@"
}
