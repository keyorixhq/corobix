#!/usr/bin/env bash
# Step 1 (and again at the end): calibration set. Same script on the reference server and on pve01,
# so old pve01 numbers can be put on one scale. On pve01 it is a run: owner's "yes" + GATE=ALLOW first.
# Usage: 01-calibrate.sh LABEL        (LABEL = ref-start | ref-end | pve01)
# Optional: CAL_TARGETS=file with lines "GO_PACKAGE_DIR<TAB>FuzzName" (fixed targets, e.g. B07) -> 60 s each, 1 worker.
source "$(dirname "$0")/env.sh"
md_record_self "$@"
label="${1:?label}"; out="$MD_RES/calibration-$label"; mkdir -p "$out"
cpu1="$(physical_cpus 1)"
log "calibrate[$label]: cpu $cpu1"
{ lscpu | grep -E 'Model name|MHz'; uname -r; go version; } > "$out/machine.txt"

# 1. CPU microbenchmarks, single core, 5 repeats, fixed core
mb="$out/mb"; mkdir -p "$mb"
cat > "$mb/go.mod" <<'EOF'
module calib
go 1.22
EOF
cat > "$mb/mb_test.go" <<'EOF'
package calib

import (
	"crypto/sha256"
	"encoding/json"
	"sort"
	"testing"
)

var sink any

func BenchmarkSHA256_64K(b *testing.B) {
	buf := make([]byte, 64<<10)
	b.SetBytes(int64(len(buf)))
	for i := 0; i < b.N; i++ {
		h := sha256.Sum256(buf)
		sink = h
	}
}

func BenchmarkMapInsert(b *testing.B) {
	for i := 0; i < b.N; i++ {
		m := make(map[int]int)
		for j := 0; j < 10000; j++ {
			m[j*7919%10007] = j
		}
		sink = m
	}
}

func BenchmarkSort(b *testing.B) {
	for i := 0; i < b.N; i++ {
		s := make([]int, 20000)
		for j := range s {
			s[j] = (j * 48271) % 2147483647
		}
		sort.Ints(s)
		sink = s
	}
}

func BenchmarkJSON(b *testing.B) {
	v := map[string]any{"a": 1, "b": []int{1, 2, 3}, "c": map[string]string{"x": "y"}}
	for i := 0; i < b.N; i++ {
		d, _ := json.Marshal(v)
		var w map[string]any
		_ = json.Unmarshal(d, &w)
		sink = w
	}
}
EOF
( cd "$mb" && GOMAXPROCS=1 taskset -c "$cpu1" go test -run '^$' -bench . -benchtime 2s -count 5 ) > "$out/microbench.txt" 2>&1 || log "WARN: microbench failed"

# 2. the fixed targets, if given: 60 s, one worker, one core; the number that counts is executions, not seconds
if [ -n "${CAL_TARGETS:-}" ] && [ -f "$CAL_TARGETS" ]; then
  while IFS=$'\t' read -r dir name; do
    [ -z "${dir:-}" ] && continue
    tag="$(echo "$dir-$name" | tr '/ ' '__')"
    ( cd "$dir" && GOMAXPROCS=1 taskset -c "$cpu1" go test -run '^$' -fuzz "^${name}\$" -fuzztime 60s -parallel 1 ) \
      > "$out/target-$tag.log" 2>&1 || true
    # last "execs: N (M/sec)" line is the calibration number
    grep -E 'execs: [0-9]+' "$out/target-$tag.log" | tail -1 | sed "s|^|$tag\t|" >> "$out/targets.tsv" || true
  done < "$CAL_TARGETS"
fi
# 3. memory bandwidth-ish and syscall-ish costs (cheap, catches a noisy neighbour or a throttled host)
python3 - > "$out/py.txt" <<'EOF'
import time, os
t=time.perf_counter(); a=bytearray(256<<20); b=bytes(a); dt=time.perf_counter()-t
print("memcopy_256MiB_s", round(dt,4))
t=time.perf_counter()
for _ in range(200000): os.getppid()
print("getppid_200k_s", round(time.perf_counter()-t,4))
EOF
log "calibrate[$label]: done -> $out"
