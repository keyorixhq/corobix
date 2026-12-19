#!/usr/bin/env bats
# Tests for scripts/pin-report.sh. Hermetic: PIN_REPORT_GO is a stub that prints
# canned `go list -m -u` output (or fails), KEYORIX_GOMOD_FILE a fixture go.mod.

SCRIPT="${BATS_TEST_DIRNAME}/../scripts/pin-report.sh"

setup() {
	R="${BATS_TEST_TMPDIR}/repo"
	mkdir -p "$R/scripts" "$R/targets/m"
	cp "$SCRIPT" "${BATS_TEST_DIRNAME}/../scripts/check-shared-pins.sh" "$R/scripts/"
	printf 'module fixture\n\ngo 1.27\n\nrequire github.com/foo/bar v1.0.0\n' >"$R/targets/m/go.mod"
	printf 'module k\n\ngo 1.27\n\nrequire github.com/foo/bar v1.0.0\n' >"${BATS_TEST_TMPDIR}/k.mod"
	export KEYORIX_GOMOD_FILE="${BATS_TEST_TMPDIR}/k.mod"
}

stub_go() { # stub_go <stdout> <exit>
	printf '#!/bin/sh\nprintf "%%s\\n" "%s"\nexit %s\n' "$1" "$2" >"${BATS_TEST_TMPDIR}/go"
	chmod +x "${BATS_TEST_TMPDIR}/go"
	export PIN_REPORT_GO="${BATS_TEST_TMPDIR}/go"
}

@test "current pins and a green guard exit 0" {
	stub_go "github.com/foo/bar v1.0.0 " 0
	run bash "$R/scripts/pin-report.sh" targets/m
	[ "$status" -eq 0 ]
	[[ "$output" == *"CURRENT"*"github.com/foo/bar"*"v1.0.0"* ]]
	[[ "$output" == *"GUARD"*"OK"* ]]
}

@test "a newer version is reported and exits 1" {
	stub_go "github.com/foo/bar v1.0.0 v1.1.0" 0
	run bash "$R/scripts/pin-report.sh" targets/m
	[ "$status" -eq 1 ]
	[[ "$output" == *"NEWER"*"v1.0.0 -> v1.1.0"* ]]
}

@test "a failing go list is an ERROR line and exit 2, never a pass" {
	stub_go "" 1
	run bash "$R/scripts/pin-report.sh" targets/m
	[ "$status" -eq 2 ]
	[[ "$output" == *"ERROR"*"go list -m -u failed (exit 1)"* ]]
}

@test "empty go list output is an ERROR, not a pass" {
	stub_go "" 0
	run bash "$R/scripts/pin-report.sh" targets/m
	[ "$status" -eq 2 ]
	[[ "$output" == *"no direct dependencies"* ]]
}

@test "guard drift is reported with the module" {
	stub_go "github.com/foo/bar v0.9.0 " 0
	sed -i.bak 's/v1.0.0/v0.9.0/' "$R/targets/m/go.mod"
	run bash "$R/scripts/pin-report.sh" targets/m
	[ "$status" -eq 1 ]
	[[ "$output" == *"GUARD"*"FAIL"* ]]
	[[ "$output" == *"harness has v0.9.0, keyorix main has v1.0.0"* ]]
}
