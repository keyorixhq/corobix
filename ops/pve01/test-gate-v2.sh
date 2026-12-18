#!/bin/bash
# Fixture tests for gate-v2.sh, and a check that gate-v2 never allows what gate-v1 denies.
# Runs on Linux and macOS with only bash and coreutils. Usage: ops/pve01/test-gate-v2.sh [path/to/gate-v1.sh]
# The v1 script is run with its paths pointed at the fixture and stubs for free, df, pgrep, pct, sleep.
# Not covered: the real /proc and /sys, `free`, `df` and `pgrep` of the host, pct, the 8 s timing.
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
GATE2=$HERE/gate-v2.sh
BASIC=$REPO/engine/telemetry/testdata/host/basic
V1=${1:-$HERE/gate-v1.sh}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/gate-v2-test.XXXXXX") || exit 2
trap '[ -n "$KEEP" ] || rm -rf "$WORK"' EXIT
fail=0; n=0
export GATE_SLEEP=0

# --- stubs and the patched v1 ---------------------------------------------------------
mkdir "$WORK/stub"
cat > "$WORK/stub/free" <<'S'
#!/bin/bash
kb=$(while read -r k v u; do [ "$k" = "MemAvailable:" ] && echo "$v"; done < "$GATE_ROOT/proc/meminfo" 2>/dev/null)
[ -n "$kb" ] && kb=$((kb / 1048576))
echo "              total        used        free      shared  buff/cache   available"
echo "Mem:              0           0           0           0           0 $kb"
S
cat > "$WORK/stub/df" <<'S'
#!/bin/bash
# df -BG rounds up
kb=$(cat "$GATE_ROOT/gate/shm_avail_kib" 2>/dev/null) || exit 1
echo Avail; echo "$(( (kb + 1048575) / 1048576 ))G"
S
cat > "$WORK/stub/pgrep" <<'S'
#!/bin/bash
c=0
case "$*" in *unattended*) for f in "$GATE_ROOT"/proc/[0-9]*/cmdline; do
	[ -e "$f" ] || continue; x=$(tr '\0' ' ' < "$f"); case $x in "claude -p You are an unattended"*) echo 1; esac; done ;; esac
exit 0
S
printf '#!/bin/bash\nexit 1\n' > "$WORK/stub/pct"
printf '#!/bin/bash\nexit 0\n' > "$WORK/stub/sleep"
chmod +x "$WORK"/stub/*
if [ -r "$V1" ]; then
	s=$(cat "$V1")
	s=${s//T=\/sys\//T=\$GATE_ROOT/sys/}
	s=${s//\/proc\/loadavg/\$GATE_ROOT/proc/loadavg}
	s=${s//\/proc\/pressure\/cpu/\$GATE_ROOT/proc/pressure/cpu}
	s=${s//'t1=$(cat $T); sleep 8; t2=$(cat $T); sleep 8; t3=$(cat $T)'/'r(){ cat $T.$1 2>/dev/null || cat $T; }; t1=$(r 1); t2=$(r 2); t3=$(r 3)'}
	printf '%s\n' "$s" > "$WORK/v1.sh"
fi

# --- helpers --------------------------------------------------------------------------
newfx() { rm -rf "$WORK/fx"; cp -R "$BASIC" "$WORK/fx"; }
settemp() { # settemp MILLIDEGREES: every cpu sensor input, legacy file included
	local f; for f in "$WORK"/fx/sys/class/hwmon/hwmon[12]/temp*_input; do echo "$1" > "$f"; done; }
out2() { GATE_ROOT=$WORK/fx "$GATE2" 2>/dev/null; }
out1() { PATH="$WORK/stub:$PATH" GATE_ROOT=$WORK/fx bash "$WORK/v1.sh" 2>/dev/null; }
word() { printf '%s\n' "$1" | sed -n 's/^\(GATE=[A-Z]*\).*/\1/p'; }

# check NAME EXPECT [stricter]: run both gates on $WORK/fx. EXPECT is ALLOW, or DENY:reason.
check() {
	local name=$1 want=$2 flag=$3 o2 w2 o1 w1 ok=1
	n=$((n + 1)); o2=$(out2); w2=$(word "$o2")
	case $want in
		ALLOW) [ "$w2" = GATE=ALLOW ] || ok=0 ;;
		DENY:*) [ "$w2" = GATE=DENY ] && case $o2 in *" ${want#DENY:} "*) true ;; *) false ;; esac || ok=0 ;;
	esac
	if [ -r "$WORK/v1.sh" ]; then
		o1=$(out1); w1=$(word "$o1")
		if [ "$w1" = GATE=ALLOW ] && [ "$w2" = GATE=DENY ] && [ "$flag" != stricter ]; then ok=0; echo "  v2 stricter than v1 without being marked: v1=$w1"; fi
		if [ "$w1" = GATE=DENY ] && [ "$w2" = GATE=ALLOW ]; then ok=0; echo "  v2 LOOSER than v1"; fi
		if [ "$flag" = "" ] && [ "$w1" != "$w2" ]; then ok=0; echo "  v1 and v2 differ: $w1 / $w2"; fi
		if [ "$flag" = "" ] && [ "$o1" != "$o2" ]; then
			# the numbers must be equal too, but v2 prints n/a where v1 printed nothing
			[ "$(printf '%s' "$o1" | sed 's/cpu_psi60= /cpu_psi60=n\/a /')" = "$o2" ] || { ok=0; echo "  v1: $(printf '%s' "$o1" | head -1)"; echo "  v2: $(printf '%s' "$o2" | head -1)"; }
		fi
	fi
	if [ $ok = 1 ]; then echo "ok   $name"; else echo "FAIL $name (want $want)"; printf '%s\n' "$o2" | sed 's/^/  /'; fail=$((fail + 1)); fi
}

# --- cases -----------------------------------------------------------------------------
newfx; settemp 70000;                              check "baseline allows"                     ALLOW
newfx; settemp 85999; check "temp avg 85.999 -> 85 allows" ALLOW
newfx; settemp 86000;                              check "temp avg 86 denies"                  "DENY:temp_avg>=86"
newfx; settemp 70000
for k in 1 2 3; do for f in "$WORK"/fx/sys/class/hwmon/hwmon[12]/temp*_input; do echo 89999 > "$f.$k"; done; done
for f in "$WORK"/fx/sys/class/hwmon/hwmon[12]/temp*_input; do echo 70000 > "$f.2"; echo 70000 > "$f.3"; done
                                                   check "temp max 89.999, avg 76 allows"      ALLOW
for f in "$WORK"/fx/sys/class/hwmon/hwmon[12]/temp*_input; do echo 90000 > "$f.1"; done
                                                   check "temp max 90, avg 76 denies"          "DENY:temp_max>=90"
newfx; settemp 70000; echo 6.00 > /dev/null
printf '5.99 5.99 5.99 1/1 1\n' > "$WORK/fx/proc/loadavg"; check "load5 5.99 allows"       ALLOW
printf '1.00 6.00 1.00 1/1 1\n' > "$WORK/fx/proc/loadavg"; check "load5 6.00 denies"       "DENY:load5>=6"
printf '9.00 5.99 9.00 1/1 1\n' > "$WORK/fx/proc/loadavg"; check "load1 and load15 do not count" ALLOW
printf '1.00 10.50 1.00 1/1 1\n' > "$WORK/fx/proc/loadavg"; check "load5 10.50 denies"      "DENY:load5>=6"
newfx; settemp 70000
sed 's/^MemAvailable:.*/MemAvailable:   12582912 kB/' "$BASIC/proc/meminfo" > "$WORK/fx/proc/meminfo"; check "mem 12.000 GiB allows" ALLOW
sed 's/^MemAvailable:.*/MemAvailable:   12582911 kB/' "$BASIC/proc/meminfo" > "$WORK/fx/proc/meminfo"; check "mem 11.999 GiB denies" "DENY:mem<12G"
newfx; settemp 70000
echo 4194304 > "$WORK/fx/gate/shm_avail_kib"; check "shm 4 GiB allows"                         ALLOW
echo 4194303 > "$WORK/fx/gate/shm_avail_kib"; check "shm 4 GiB minus 1 KiB denies (v1 rounded up)" "DENY:shm_free<4G" stricter
echo 3145728 > "$WORK/fx/gate/shm_avail_kib"; check "shm 3 GiB denies"                         "DENY:shm_free<4G"
newfx; settemp 70000
mkdir "$WORK/fx/proc/103"; printf 'claude\0-p\0You are an unattended x\0' > "$WORK/fx/proc/103/cmdline"
                                                   check "dev_sessions 3 denies"               "DENY:dev_sessions>=3"
mkdir "$WORK/fx/proc/104"; printf 'claude\0-p\0hello\0' > "$WORK/fx/proc/104/cmdline"
rm -r "$WORK/fx/proc/103";                         check "dev_sessions 2 plus a claude -p other prompt allows" ALLOW
newfx; settemp 70000; rm -r "$WORK/fx/proc/100" "$WORK/fx/proc/102"; check "dev_sessions 0 allows" ALLOW
newfx; rm -r "$WORK"/fx/sys/class/hwmon/hwmon*;    check "no temperature file at all denies"   "DENY:temp_unreadable" stricter
newfx; settemp 70000; echo garbage > "$WORK/fx/sys/class/hwmon/hwmon2/temp1_input"
                                                   check "legacy temp file unparsable denies"  "DENY:temp_unreadable" stricter
newfx; settemp 70000; : > "$WORK/fx/sys/class/hwmon/hwmon2/temp1_input"
                                                   check "legacy temp file empty denies"       "DENY:temp_unreadable" stricter
newfx; settemp 70000; echo 95000 > "$WORK/fx/sys/class/hwmon/hwmon1/temp2_input"
                                                   check "hot sensor other than the legacy one denies" "DENY:temp_max>=90" stricter
newfx; settemp 70000; echo 99000 > "$WORK/fx/sys/class/hwmon/hwmon0/temp1_input"
                                                   check "hot non-cpu sensor (nvme) is ignored" ALLOW
newfx; settemp 70000; rm "$WORK/fx/sys/class/hwmon/hwmon2/temp1_input"
                                                   check "legacy file gone, other cpu sensors read, allows" ALLOW stricter
newfx; settemp 70000; rm "$WORK/fx/sys/class/hwmon/hwmon2/temp1_input"; echo 91000 > "$WORK/fx/sys/class/hwmon/hwmon2/temp2_input"
                                                   check "legacy file gone, hot cpu sensor denies" "DENY:temp_max>=90" stricter
newfx; settemp 70000; rm "$WORK/fx/proc/pressure/cpu"; mkdir "$WORK/fx/proc/pressure/cpu"
                                                   check "unreadable pressure file does not change the decision" ALLOW
out=$(out2); case $out in *"cpu_psi60=n/a "*) echo "ok   unreadable pressure prints n/a" ;; *) echo "FAIL pressure n/a: $out"; fail=$((fail + 1)) ;; esac; n=$((n + 1))
newfx; settemp 70000; rm "$WORK/fx/proc/loadavg";  check "no loadavg denies"                   "DENY:load_unreadable" stricter
newfx; settemp 70000; rm "$WORK/fx/proc/meminfo";  check "no meminfo denies"                   "DENY:mem_unreadable" stricter
newfx; settemp 70000; rm "$WORK/fx/gate/shm_avail_kib"; check "shm unreadable denies"         "DENY:shm_unreadable" stricter
newfx; settemp 70000; echo 'x' > "$WORK/fx/proc/loadavg"; check "garbage loadavg denies"       "DENY:load_unreadable" stricter

# --- the shared fixture: the numbers of expect.env (engine/telemetry/host_fixture_test.go reads the same file) ---
newfx; o=$(out2); e=$BASIC/expect.env; get() { sed -n "s/^$1=//p" "$e"; }
want="temp_avg=$(( $(get cpu_temp_mc) / 1000 ))C temp_max=$(( $(get cpu_temp_mc) / 1000 ))C load=$(get load1)/$(get load5)/$(get load15) mem_avail=$(( $(get mem_available_kib) / 1048576 ))G cpu_psi60=$(get psi_cpu_some_avg60) dev_sessions=$(get dev_sessions) pd2_procs=0 shm_free=$(( $(get shm_avail_kib) / 1048576 ))G"
n=$((n + 1)); if [ "$(printf '%s\n' "$o" | head -1)" = "$want" ]; then echo "ok   shared fixture numbers equal expect.env"; else echo "FAIL shared fixture"; echo "  want $want"; printf '%s\n' "$o" | sed 's/^/  got  /'; fail=$((fail + 1)); fi
n=$((n + 1)); if [ "$(out2 | tail -1)" = "GATE=ALLOW" ] && [ "$(GATE_ROOT=$WORK/fx "$GATE2" 2>&1 >/dev/null)" != "" ]; then echo "ok   test mode says so on stderr"; else echo "FAIL test mode marker"; fail=$((fail + 1)); fi
[ -r "$WORK/v1.sh" ] || echo "NOTE: no gate-v1 at $V1; the v1 comparison was skipped"

echo "$n checks, $fail failed"
[ $fail = 0 ]
