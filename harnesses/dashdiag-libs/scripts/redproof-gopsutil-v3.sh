#!/bin/sh
# Red-proof for the gopsutil v4 regression guards: run the SAME guards against
# the pinned v3.24.5 (import path rewritten in a scratch copy) and require that
# every guard FAILS (v3 panics) while every positive control PASSES (the
# harness reaches the parsers on v3 too). Run from harnesses/dashdiag-libs.
set -eu

here=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cp "$here/go.mod" "$here/go.sum" "$tmp/"
for f in gopsutil_v4_fuzz_test.go gopsutil_v4_guard_test.go; do
  sed 's#shirou/gopsutil/v4#shirou/gopsutil/v3#' "$here/$f" > "$tmp/${f%_test.go}_asv3_test.go"
done

cd "$tmp"
out="$tmp/out.txt"
GOFLAGS=-mod=mod go test -count=1 -run 'TestGuardV4|TestPositiveControl|TestKnownOpenV4' -v . > "$out" 2>&1 || true

rc=0
for g in TestGuardV4_NetDevShortLine TestGuardV4_NetDevTooFewLines \
         TestGuardV4_DiskPartitionsShortMountinfo TestGuardV4_NetUnixSixFieldLine \
         TestGuardV4_SwapsShortHeader; do
  if grep -q -- "--- FAIL: $g " "$out"; then echo "RED   ok  $g"; else echo "NOT RED   $g"; rc=1; fi
done
for p in TestPositiveControl_NetDevParsed TestPositiveControl_HostProcNetDevViaIOCounters \
         TestPositiveControl_TCPParsed TestPositiveControl_SwapsParsed TestPositiveControl_MountinfoParsed; do
  if grep -q -- "--- PASS: $p " "$out"; then echo "GREEN ok  $p"; else echo "NOT GREEN $p"; rc=1; fi
done
exit $rc
