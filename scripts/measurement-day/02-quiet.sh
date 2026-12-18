#!/usr/bin/env bash
# Step 2: quiet, fixed-speed machine; record how it is set. Root.
source "$(dirname "$0")/env.sh"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
cpupower frequency-set -g performance >/dev/null 2>&1 || log "WARN: could not set governor"
# boost off: fixed frequency makes timing results comparable (AMD and Intel paths)
[ -w /sys/devices/system/cpu/cpufreq/boost ] && echo 0 > /sys/devices/system/cpu/cpufreq/boost
[ -w /sys/devices/system/cpu/intel_pstate/no_turbo ] && echo 1 > /sys/devices/system/cpu/intel_pstate/no_turbo
systemctl stop irqbalance unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
{
  echo "# machine state $(date -u +%FT%TZ)"
  uname -a; lscpu | grep -E 'Model name|Thread|Core|Socket|MHz|L3'
  echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
  echo "boost: $(cat /sys/devices/system/cpu/cpufreq/boost 2>/dev/null || cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || echo n/a)"
  free -h | head -2; df -h "$MD_ROOT" | tail -1
} | tee "$MD_RES/machine.txt"
log "quiet: done; CPUs for 8 real cores = $(physical_cpus 8)"
