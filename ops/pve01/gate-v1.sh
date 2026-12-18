#!/bin/bash
# pve01 launch gate for new fuzzer-design sessions. Prints GATE=ALLOW or GATE=DENY and the numbers.
T=/sys/class/hwmon/hwmon2/temp1_input
t1=$(cat $T); sleep 8; t2=$(cat $T); sleep 8; t3=$(cat $T)
tavg=$(( (t1+t2+t3)/3000 )); tmax=$(( $(printf "%s\n" $t1 $t2 $t3 | sort -n | tail -1)/1000 ))
read l1 l5 l15 _ < /proc/loadavg
mem=$(free -g | awk '/^Mem/{print $7}')
dev=$(pgrep -f "^claude -p You are an unattended" | wc -l)
pd2=$(pct exec 270 -- pgrep -f pg-differential-campaign 2>/dev/null | wc -l)
shm=$(df -BG --output=avail /dev/shm | tail -1 | tr -dc 0-9)
psi=$(awk -F'avg60=' '/^some/{split($2,a," "); print a[1]}' /proc/pressure/cpu)
why=""
[ "$tavg" -ge 86 ] && why="$why temp_avg>=86"
[ "$tmax" -ge 90 ] && why="$why temp_max>=90"
awk "BEGIN{exit !($l5>=6)}" && why="$why load5>=6"
[ "$mem" -lt 12 ] && why="$why mem<12G"
[ "$shm" -lt 4 ] && why="$why shm_free<4G"
[ "$dev" -ge 3 ] && why="$why dev_sessions>=3"
echo "temp_avg=${tavg}C temp_max=${tmax}C load=$l1/$l5/$l15 mem_avail=${mem}G cpu_psi60=$psi dev_sessions=$dev pd2_procs=$pd2 shm_free=${shm}G"
if [ -z "$why" ]; then echo GATE=ALLOW; else echo "GATE=DENY ($why )"; fi
