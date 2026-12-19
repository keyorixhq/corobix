#!/usr/bin/env bash
# check-machine.sh
# Pre-flight for the measurement host (see PROTOCOL.md "Machine"). Prints what it finds and
# exits non-zero on a hard violation: CPU governor not "performance", turbo enabled, or the
# 1-minute load above MAX_LOAD (default 0.5). Where a value cannot be read (macOS, containers)
# it says "unknown" and does not fail; the Mac dry run is not a measurement host.
set -euo pipefail
LOG_TAG=machine
# shellcheck source=lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

bad=0
max_load="${MAX_LOAD:-0.5}"

gov_file=/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
if [ -r "$gov_file" ]; then
	gov="$(cat "$gov_file")"
	log "governor: $gov"
	if [ "$gov" != performance ]; then
		log "VIOLATION: governor must be performance (cpupower frequency-set -g performance)"
		bad=1
	fi
else
	log "governor: unknown (no $gov_file)"
fi

if [ -r /sys/devices/system/cpu/intel_pstate/no_turbo ]; then
	nt="$(cat /sys/devices/system/cpu/intel_pstate/no_turbo)"
	log "intel_pstate no_turbo: $nt"
	if [ "$nt" != 1 ]; then
		log "VIOLATION: turbo must be off (echo 1 > /sys/devices/system/cpu/intel_pstate/no_turbo)"
		bad=1
	fi
elif [ -r /sys/devices/system/cpu/cpufreq/boost ]; then
	b="$(cat /sys/devices/system/cpu/cpufreq/boost)"
	log "cpufreq boost: $b"
	if [ "$b" != 0 ]; then
		log "VIOLATION: boost must be off (echo 0 > /sys/devices/system/cpu/cpufreq/boost)"
		bad=1
	fi
else
	log "turbo: unknown"
fi

if [ -r /proc/loadavg ]; then
	load="$(cut -d' ' -f1 /proc/loadavg)"
else
	load="$(uptime | sed 's/.*load averages*: *//; s/[, ].*//')"
fi
log "load average (1 min): $load, limit $max_load"
if awk -v l="$load" -v m="$max_load" 'BEGIN { exit !(l > m) }'; then
	log "VIOLATION: machine is not quiet; stop other work and let the load settle"
	bad=1
fi

log "cpus: $(getconf _NPROCESSORS_ONLN 2>/dev/null || echo unknown), CPU_PIN=${CPU_PIN:-unset}, PARALLEL=$PARALLEL"
if [ -n "${CPU_PIN:-}" ] && ! command -v taskset >/dev/null 2>&1; then
	log "VIOLATION: CPU_PIN is set but taskset is not installed"
	bad=1
fi
for tool in go python3; do
	command -v "$tool" >/dev/null || { log "VIOLATION: $tool not on PATH"; bad=1; }
done
log "go: $(go version 2>/dev/null || echo missing); pinned: $PINNED_GO_VERSION"
if [ -n "${GOSENTRY_GO:-}" ]; then
	log "gosentry go: $("$GOSENTRY_GO" version 2>&1 | head -n 1); pinned commit $GOSENTRY_PINNED_COMMIT"
else
	log "GOSENTRY_GO: unset"
fi

if [ "$bad" -eq 0 ]; then log "machine check passed"; else log "machine check FAILED"; fi
exit "$bad"
