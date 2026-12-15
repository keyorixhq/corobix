#!/usr/bin/env bash
# Test for pick-fuzz-target.sh: a stub is skipped, the hint chooses between real targets, a missing target exits 1.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); PICK="$HERE/pick-fuzz-target.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/internal/secrettemplate" "$T/scripts/ci/testreach" "$T/scripts/fuzzing/calgap"
printf 'package s\n\nfunc FuzzParse(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, s string) { Guard("secrettemplate.parse") })\n}\n' > "$T/internal/secrettemplate/r_test.go"
printf 'package c\n\nfunc FuzzParse(f *testing.F) {}\n\nfunc FuzzOther(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, s string) {})\n}\n' > "$T/scripts/ci/testreach/m_test.go"
printf 'package g\n\nfunc FuzzParse(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, s string) {})\n}\n' > "$T/scripts/fuzzing/calgap/g_test.go"
fail=0
chk() { [ "$2" = "$3" ] || { echo "FAIL $1: got '$2' want '$3'"; fail=1; }; }
chk "hint picks the package that mentions the label" "$(bash "$PICK" "$T" FuzzParse guard.go_secrettemplate.parse_exceeded 2>/dev/null)" "$T/internal/secrettemplate/r_test.go"
chk "no hint: first sorted real target, never the stub" "$(bash "$PICK" "$T" FuzzParse 2>/dev/null)" "$T/internal/secrettemplate/r_test.go"
chk "stub function is not used when a real one exists (FuzzOther unique)" "$(bash "$PICK" "$T" FuzzOther 2>/dev/null)" "$T/scripts/ci/testreach/m_test.go"
bash "$PICK" "$T" FuzzNoSuch >/dev/null 2>&1; chk "missing target exit code" "$?" "1"
bash "$PICK" "$T" 'bad name' >/dev/null 2>&1; chk "bad name exit code" "$?" "64"
[ "$fail" = 0 ] && echo "pick-fuzz-target: ok"; exit "$fail"
