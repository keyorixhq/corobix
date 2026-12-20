#!/usr/bin/env bash
# redproof.sh: red/green proof for the resguard guards. For each guard it copies the
# module to a scratch dir, plants a defect in the COPY (the tree is never edited),
# and requires the named tests to FAIL there and PASS on the untouched tree.
#
#   resguard/redproof.sh            run all proofs, print one line per proof
#
# Exit 0 only when every proof is red on the mutant and green on the original.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/resguard-redproof.XXXXXX")"
rc=0

say() { printf 'redproof: %s\n' "$*"; }

run_tests() { # dir regex -> exit status of go test
	(cd "$1" && go test -count=1 -run "$2" ./... >"$work/last.log" 2>&1)
}

# proof NAME TESTREGEX FILE SED-EXPR
proof() {
	local name="$1" re="$2" file="$3" expr="$4" dir="$work/$1"
	mkdir -p "$dir"
	cp "$here"/*.go "$here/go.mod" "$dir/"
	if ! sed -i.orig -e "$expr" "$dir/$file" || cmp -s "$dir/$file" "$dir/$file.orig"; then
		say "$name: mutation did not change $file (stale proof)"; rc=1; return
	fi
	if run_tests "$here" "$re"; then green=ok; else green=FAIL; fi
	if run_tests "$dir" "$re"; then red=NOT-RED; else red=red; fi
	say "$name: original=$green mutant=$red"
	if [ "$green" != ok ] || [ "$red" != red ]; then rc=1; fi
	if [ "$red" = red ]; then grep -E '^\s*--- FAIL|resguard_test.go' "$work/last.log" | head -n 4; fi
}

proof no-window-lock 'TestConcurrent' resguard.go \
	's/^func lockMeasure() bool {$/func lockMeasure() bool {\n\tif true {\n\t\treturn false\n\t}/'
# ^ an always-unserialised window is the "no lock" defect: alloc/live-heap unmeasured, so
#   the concurrent tests (which require serialised, sampled windows) must go red.
proof alloc-meter-removed 'TestPlantedQuadraticAllocationFailsGuard' budget.go \
	'/{"alloc_bytes", allocMeasured/d'
proof drift-disarmed 'TestPlantedGrowingHeapFailsDrift|TestPlantedFDLeakFailsDrift' drift.go \
	's/driftK             = 5/driftK             = 1 << 30/'
proof airgap-disarmed 'TestNetMeterAirGap' budget.go \
	's/if c.NonLoopbackDials > 0 {/if false {/'
proof live-heap-absolute 'TestLiveHeapIsPerInputDelta' resguard.go \
	's/c.LiveHeap = heapDelta(afterHeap, baseHeap)/c.LiveHeap = afterHeap/'

say "scratch dir $work left for inspection (remove it by hand)"
exit "$rc"
