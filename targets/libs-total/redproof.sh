#!/usr/bin/env bash
# redproof.sh: red/green proof for the libs-total oracles. For each oracle it copies
# this module (and resguard, which it replaces into) to a scratch tree, disarms the
# oracle's check in the COPY, and requires the oracle's self-test to FAIL there and
# PASS on the untouched tree. The working tree is never edited; the scratch tree
# stays under $TMPDIR (recursive delete is refused in the sandbox).
#
#   targets/libs-total/redproof.sh
#
# Exit 0 only when every oracle is red on its mutant and green on the original.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/libstotal-redproof.XXXXXX")"
rc=0

say() { printf 'redproof: %s\n' "$*"; }

run_tests() { # dir regex -> go test exit status
	(cd "$1" && go test -count=1 -run "$2" . >"$work/last.log" 2>&1)
}

# proof NAME TESTREGEX FILE FROM TO   (FROM/TO are literal strings; FROM must occur)
proof() {
	local name="$1" re="$2" file="$3" from="$4" to="$5" dir="$work/$1"
	mkdir -p "$dir/targets" "$dir/resguard"
	cp -R "$here" "$dir/targets/libs-total"
	cp "$root"/resguard/*.go "$root/resguard/go.mod" "$dir/resguard/"
	if ! grep -qF -- "$from" "$dir/targets/libs-total/$file"; then
		say "$name: mutation anchor not found in $file (stale proof)"; rc=1; return
	fi
	FROM="$from" TO="$to" perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$dir/targets/libs-total/$file"
	say "$name: planting defect in scratch copy of $file"
	if run_tests "$here" "$re"; then green=ok; else green=FAIL; fi
	if run_tests "$dir/targets/libs-total" "$re"; then red=NOT-RED; else red=red; fi
	say "$name: original=$green mutant=$red"
	if [ "$green" != ok ] || [ "$red" != red ]; then rc=1; fi
}

C=TestCBOROraclesCatchPlantedDefects
proof cbor-wellformed "$C/decode-implies-wellformed" cbor_fuzz_test.go 'err := wellformed(data); err != nil {' 'err := wellformed(data); err != nil && false {'
proof cbor-fixpoint "$C/canonical-fixpoint" cbor_fuzz_test.go 'if !bytes.Equal(b1, b2) {' 'if false {'
proof cbor-encoders "$C/encoders-agree" cbor_fuzz_test.go '} else if canon(got) != want {' '} else if false {'
proof cbor-chunking "$C/chunk-invariance" cbor_fuzz_test.go 'if got.String() != whole.String() {' 'if false {'
proof cbor-raw "$C/raw-identity" cbor_fuzz_test.go 'if !bytes.Equal(raw, data) {' 'if false {'
proof cbor-raw-marshal "$C/raw-identity" cbor_fuzz_test.go 'if !bytes.Equal(out, data) {' 'if false {'
J=TestJSONSchemaOraclesCatchPlantedDefects
proof js-roundtrip "$J/parse-roundtrip" jsonschema_fuzz_test.go 'if canon(v1) != canon(v2) {' 'if false {'
proof js-determinism "$J/deterministic" jsonschema_fuzz_test.go 'if a != b {' 'if false {'
Y=TestYAMLOraclesCatchPlantedDefects
proof yaml-roundtrip "$Y/roundtrip" yaml_fuzz_test.go 'if canon(v1) != canon(v2) {' 'if false {'
proof yaml-chunking "$Y/chunk-invariance" yaml_fuzz_test.go 'if fmt.Sprint(a, ac) != fmt.Sprint(b, bc) {' 'if false {'

if [ "$rc" -eq 0 ]; then say "all oracles proven"; else say "FAILED"; fi
exit "$rc"
