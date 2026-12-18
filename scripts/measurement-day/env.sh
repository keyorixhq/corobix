# shellcheck shell=bash
# Common settings for the measurement day. Sourced by every step. Runs ON the dedicated server only.
# Everything here is overridable from the environment.
set -euo pipefail
export MD_ROOT="${MD_ROOT:-/srv/md}"                  # work area on the server
export MD_RUN="${MD_RUN:-$(date -u +%Y%m%dT%H%M%SZ)}" # one id per day of measurements
export MD_RES="${MD_RES:-$MD_ROOT/results/$MD_RUN}"
export GO_VERSION="${GO_VERSION:-1.27.3}"             # same as the pd2 campaign
export PATH="/usr/local/go/bin:$PATH"
mkdir -p "$MD_ROOT" "$MD_RES"

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$MD_RES/day.log"; }

# physical_cpus N [START]: comma list of N CPUs, one hardware thread per physical core,
# starting at the START-th core (default 0). SMT siblings are never used, so "N cores" means N real cores.
physical_cpus() {
  local n="$1" start="${2:-0}"
  lscpu -p=CPU,CORE,SOCKET | grep -v '^#' | awk -F, '!seen[$2","$3]++ {print $1}' \
    | sed -n "$((start+1)),$((start+n))p" | paste -sd, -
}
