#!/usr/bin/env bash
# Cross-replay the B08 crashers (no fuzzing): every kept crasher against both trees' generated harness.
set -u
B=/mnt/data/recall1/trees/B08
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS= GOWORK=off GOMAXPROCS=2
g=$(bash /mnt/data/wave8/gate.sh 2>&1 | tail -2 | tr '\n' ' '); echo "gate: $g"
case "$g" in *GATE=ALLOW*) ;; *) echo "gate DENY: not running"; exit 3 ;; esac
for src in vuln fixed; do
  for c in "$B/$src"/html/.crbx-fz/harness/root/testdata/fuzz/FuzzCrbx_Parse/*; do
    n=$(basename "$c"); echo "=== crasher $n (from $src): $(wc -c < "$c") bytes"; head -c 300 "$c"; echo
    for dst in vuln fixed; do
      h="$B/$dst/html/.crbx-fz/harness/root"
      cp "$c" "$h/testdata/fuzz/FuzzCrbx_Parse/xrep_$n"
      out=$( cd "$h" && nice -n 10 timeout 120 go test -run "FuzzCrbx_Parse/xrep_$n\$" -count=1 . 2>&1 ); rc=$?
      rm -f "$h/testdata/fuzz/FuzzCrbx_Parse/xrep_$n"
      echo "  on $dst: rc=$rc | $(echo "$out" | grep -m2 -E '^(--- FAIL|FAIL|panic|ok |.*cost|.*timeout)' | tr '\n' ' ' | cut -c1-200)"
    done
  done
done
