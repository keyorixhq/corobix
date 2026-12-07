#!/bin/bash
# Deterministic overhead: ns/op of BenchmarkOverhead, 10 runs per configuration.
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/.."
for cfg in "a:go:X=1" "b:$here/taintgo:X=1" "c:$here/taintgo:TAINT_EMBED=1" "d:$here/taintgo:TAINT_EMBED=2"; do
  IFS=: read n tool e <<<"$cfg"
  echo "== $n"
  env $e $tool test -vet=off -run XXX -bench Overhead -benchtime 2s -count 10 ./taint/ 2>&1 | grep ^Benchmark
done
