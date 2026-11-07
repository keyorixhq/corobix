#!/bin/bash
# V4 overhead: execs/s of FuzzOverhead under 4 configurations x 3 runs.
# a = plain go test; b = overlay, hook on, no marker; c = marker embedded, no sink flow;
# d = marker reaches os.Stat (Expect-ed flow).  Pin to one core by the caller (taskset).
set -u
T=${1:-30s}
run() { # name envvar mode
  for i in 1 2 3; do
    out=$(env $2 $3 test -count=1 -vet=off -run XXX -fuzz FuzzOverhead -fuzztime $T -parallel 1 ./taint/ 2>&1 | grep -E '^fuzz: elapsed' | tail -1)
    echo "$1 run$i: $out"
  done
}
here=$(cd "$(dirname "$0")" && pwd)
run a "X=1" go
run b "X=1" "$here/taintgo"
run c "TAINT_EMBED=1" "$here/taintgo"
run d "TAINT_EMBED=2" "$here/taintgo"
