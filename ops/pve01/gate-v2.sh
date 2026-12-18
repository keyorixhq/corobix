#!/bin/bash
# pve01 launch gate v2. Prints the line of numbers and GATE=ALLOW or GATE=DENY (reasons).
# Same thresholds and output as gate.sh (v1); reads the sources listed in
# docs/design/2026-12-11-run-telemetry-schema.md ("Host sources"), the same ones
# engine/telemetry reads. Needs only bash and coreutils.
#   GATE_ROOT   read proc/, sys/ and gate/ below this directory (tests); default the real host
#   GATE_SLEEP  seconds between the three temperature readings (default 8)
# Anything it cannot read or parse is a reason to DENY, never a reason to allow.

R=${GATE_ROOT:-}
R=${R%/}
[ -n "$R" ] && echo "gate-v2: TEST MODE, reading $R, not the host" >&2
SLEEP=${GATE_SLEEP:-8}
CPU_SENSORS=" coretemp k10temp zenpower cpu_thermal "   # as cpuSensors in engine/telemetry/host_linux.go
LEGACY=$R/sys/class/hwmon/hwmon2/temp1_input             # the one file gate.sh (v1) read; always part of the maximum

# readnum FILE K: print FILE (in test mode FILE.K when present) if it holds only digits.
readnum() {
	local f=$1 v
	if [ -n "$R" ] && [ -r "$f.$2" ]; then f=$f.$2; fi
	read -r v 2>/dev/null < "$f" || [ -n "$v" ] || return 1
	case $v in '' | *[!0-9]*) return 1 ;; esac
	echo "$v"
}

# reading K: highest processor temperature in millidegrees, or fail.
reading() {
	local k=$1 best="" v n nm d f
	if [ -e "$LEGACY" ] || { [ -n "$R" ] && [ -e "$LEGACY.$k" ]; }; then
		best=$(readnum "$LEGACY" "$k") || return 1
	fi
	for n in "$R"/sys/class/hwmon/hwmon*/name; do
		[ -e "$n" ] || continue
		nm=""
		read -r nm 2>/dev/null < "$n" || [ -n "$nm" ] || continue
		case "$CPU_SENSORS" in *" $nm "*) ;; *) continue ;; esac
		d=${n%/name}
		for f in "$d"/temp*_input; do
			[ -e "$f" ] || continue
			v=$(readnum "$f" "$k") || continue
			if [ -z "$best" ] || [ "$v" -gt "$best" ]; then best=$v; fi
		done
	done
	[ -n "$best" ] || return 1
	echo "$best"
}

why=""
tavg="?"; tmax="?"
t1=$(reading 1); r1=$?; sleep "$SLEEP"
t2=$(reading 2); r2=$?; sleep "$SLEEP"
t3=$(reading 3); r3=$?
if [ $r1 -eq 0 ] && [ $r2 -eq 0 ] && [ $r3 -eq 0 ]; then
	tavg=$(( (t1 + t2 + t3) / 3000 ))
	tmax=$t1
	[ "$t2" -gt "$tmax" ] && tmax=$t2
	[ "$t3" -gt "$tmax" ] && tmax=$t3
	tmax=$(( tmax / 1000 ))
	[ "$tavg" -ge 86 ] && why="$why temp_avg>=86"
	[ "$tmax" -ge 90 ] && why="$why temp_max>=90"
else
	why="$why temp_unreadable"
fi

l1="?"; l5="?"; l15="?"
read -r l1 l5 l15 _ 2>/dev/null < "$R/proc/loadavg"
case $l5 in
	'' | *[!0-9.]* | *.*.* | .*) why="$why load_unreadable" ;;
	*) l5i=${l5%%.*}   # load5>=6 exactly when the integer part is >= 6
	   [ "$l5i" -ge 6 ] && why="$why load5>=6" ;;
esac

mem=""
while read -r k v u; do
	if [ "$k" = "MemAvailable:" ] && [ "$u" = "kB" ]; then mem=$v; break; fi
done 2>/dev/null < "$R/proc/meminfo"
case $mem in '' | *[!0-9]*) mem="?"; why="$why mem_unreadable" ;; *)
	mem=$(( mem / 1048576 ))
	[ "$mem" -lt 12 ] && why="$why mem<12G" ;;
esac

if [ -n "$R" ]; then shmkib=$(cat "$R/gate/shm_avail_kib" 2>/dev/null)
else shmkib=$(df -P -k /dev/shm 2>/dev/null | tail -1 | { read -r _ _ _ a _; echo "$a"; }); fi
case $shmkib in '' | *[!0-9]*) shm="?"; why="$why shm_unreadable" ;; *)
	shm=$(( shmkib / 1048576 ))   # rounded down; v1 rounded up (df -BG), so v2 can only be stricter
	[ "$shm" -lt 4 ] && why="$why shm_free<4G" ;;
esac

dev=0
for f in "$R"/proc/[0-9]*/cmdline; do
	[ -e "$f" ] || continue
	c=$(tr '\0' ' ' 2>/dev/null < "$f")
	case $c in "claude -p You are an unattended"*) dev=$((dev + 1)) ;; esac
done
[ "$dev" -ge 3 ] && why="$why dev_sessions>=3"

pd2=0
if [ -n "$R" ]; then
	[ -r "$R/gate/pd2_procs" ] && pd2=$(cat "$R/gate/pd2_procs")
elif command -v pct > /dev/null 2>&1; then
	pd2=$(pct exec 270 -- pgrep -f pg-differential-campaign 2>/dev/null | wc -l | tr -dc 0-9)
fi

psi="n/a"
while read -r kind a b _; do
	if [ "$kind" = "some" ]; then
		case ${b#avg60=} in '' | *[!0-9.]*) ;; *) psi=${b#avg60=} ;; esac
		break
	fi
done 2>/dev/null < "$R/proc/pressure/cpu"

echo "temp_avg=${tavg}C temp_max=${tmax}C load=$l1/$l5/$l15 mem_avail=${mem}G cpu_psi60=$psi dev_sessions=$dev pd2_procs=$pd2 shm_free=${shm}G"
if [ -z "$why" ]; then echo GATE=ALLOW; else echo "GATE=DENY ($why )"; fi
