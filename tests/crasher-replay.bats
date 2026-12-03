#!/usr/bin/env bats
# scripts/crasher-replay.sh against REAL `go test` on a tiny module: the verdicts it prints are
# what crasher-process.sh turns into "fixed on main" / "reproduces" / "UNVERIFIED".
# Needs `go` on PATH; no network (the module has no dependencies).

REPO="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"
REPLAY="${REPLAY:-$REPO/scripts/crasher-replay.sh}"

mkwt() { # <dir> <bug|fixed|skip>
  mkdir -p "$1/internal/foo"
  printf 'module example.com/m\n\ngo 1.21\n' > "$1/go.mod"
  case "$2" in
    bug)   body='if string(b) == "boom" { t.Fatalf("boom") }' ;;
    fixed) body='_ = b' ;;
    skip)  body='if os.Getenv("KEYORIX_TEST_PG_DSN") == "" { t.Skip("needs a database") }; if string(b) == "boom" { t.Fatalf("boom") }' ;;
  esac
  cat > "$1/internal/foo/foo_test.go" <<EOF
package foo

import (
	"os"
	"testing"
)

var _ = os.Getenv

func FuzzBug(f *testing.F) {
	f.Add([]byte("a"))
	f.Fuzz(func(t *testing.T, b []byte) {
		$body
	})
}
EOF
}

setup() {
  T="$(mktemp -d)"; export T HOME="$T/home"; mkdir -p "$HOME"
  export GOFLAGS= GOTOOLCHAIN=local GOCACHE="${GOCACHE:-$(go env GOCACHE)}"
  printf 'go test fuzz v1\n[]byte("boom")\n' > "$T/crasher"
}
teardown() { rm -rf "$T"; }

line() { "$REPLAY" "$@" 2> "$T/err"; }

@test "bug present: FAIL 3/3 with the package dir and the first failure line" {
  mkwt "$T/wt" bug
  out=$(line "$T/wt" FuzzBug "$T/crasher")
  [[ "$out" == FAIL$'\t'3/3$'\t'internal/foo$'\t'0$'\t'* ]]
  [[ "$out" == *boom* ]]
}
@test "bug fixed: PASS 0/3" {
  mkwt "$T/wt" fixed
  out=$(line "$T/wt" FuzzBug "$T/crasher")
  [[ "$out" == PASS$'\t'0/3$'\t'internal/foo$'\t'0$'\t'* ]]
}
@test "a skipped test is SKIP, not PASS (go test exits 0 on a skip)" {
  mkwt "$T/wt" skip
  out=$(line "$T/wt" FuzzBug "$T/crasher")
  [[ "$out" == SKIP$'\t'0/3$'\t'* ]]
}
@test "the same test with a DSN file present really runs (and fails): the skip was the missing database" {
  mkwt "$T/wt" skip
  echo 'postgres://example' > "$T/dsn"
  out=$(CR_PG_DSN_FILE="$T/dsn" line "$T/wt" FuzzBug "$T/crasher")
  [[ "$out" == FAIL$'\t'3/3$'\t'* ]]
}
@test "unknown target: NO_TARGET" {
  mkwt "$T/wt" bug
  out=$(line "$T/wt" FuzzNope "$T/crasher")
  [[ "$out" == NO_TARGET$'\t'* ]]
}
@test "a file that is not a Go fuzz corpus entry: NOT_GOFUZZ, nothing run" {
  mkwt "$T/wt" bug
  echo 'not a corpus file' > "$T/junk"
  out=$(line "$T/wt" FuzzBug "$T/junk")
  [[ "$out" == NOT_GOFUZZ$'\t'* ]]
}
@test "the reproducer is removed from the checkout afterwards" {
  mkwt "$T/wt" bug
  line "$T/wt" FuzzBug "$T/crasher" > /dev/null
  [ -z "$(ls "$T/wt/internal/foo/testdata/fuzz/FuzzBug" 2>/dev/null)" ]
}
@test "a function name that is not Fuzz[A-Za-z0-9_]* is refused (64)" {
  mkwt "$T/wt" bug
  run "$REPLAY" "$T/wt" 'FuzzBug; touch PWNED' "$T/crasher"
  [ "$status" = 64 ]
  [ ! -e PWNED ]
}
@test "nested module (own go.mod below the checkout root) is replayed with GOWORK=off" {
  mkwt "$T/wt/sub" bug
  printf 'go 1.21\n\nuse ./sub\n' > "$T/wt/go.work"
  out=$(line "$T/wt" FuzzBug "$T/crasher")
  [[ "$out" == FAIL$'\t'3/3$'\t'sub/internal/foo$'\t'* ]]
}
@test "a build failure is ERROR, never a reproduction" {
  mkwt "$T/wt" bug
  echo 'func broken( {' >> "$T/wt/internal/foo/foo_test.go"
  out=$(line "$T/wt" FuzzBug "$T/crasher")
  [[ "$out" == ERROR$'\t'* ]]
}
