#!/usr/bin/env bash
# Run the full self-test matrix on Linux, including the sanitizers macOS lacks.
# Prints one line per step: PASS, FAIL, SKIPPED (cannot run here, reason given) or UNSUPPORTED
# (tried; the tool cannot work in this combination). SKIPPED and UNSUPPORTED are never PASS. First run on Linux: Debian 13, gcc 14.2, Go 1.24.4 (2026-11-07), see README.
set -u
cd "$(dirname "$0")"
fail=0
# skip NAME REASON: a check that cannot run here. Reported as SKIPPED, never as PASS, and it does not fail the run.
skip() { echo "SKIPPED $1 ($2)"; }
step() { local name=$1; shift; if "$@" >/tmp/crbx-fz-cgo-step.log 2>&1; then echo "PASS $name"; else echo "FAIL $name"; tail -5 /tmp/crbx-fz-cgo-step.log | sed 's/^/     /'; fail=1; fi; }

step "go vet"                  go vet ./...
step "unit tests (all oracles)" go test ./... -count=1
step "race detector"           go test -race ./conc ./boundary ./rss -count=1
if command -v clang >/dev/null 2>&1; then
  step "C coverage example"      env CC=clang CGO_CFLAGS_ALLOW='-fsanitize-coverage=.*' go test -tags covdemo ./cover -count=1
else
  skip "C coverage example" "needs clang for -fsanitize-coverage=trace-pc-guard; gcc does not have it"
fi
# sancfg matrix: ASan (go -asan), UBSan, LSan are exercised by its own tests on Linux.
step "sancfg matrix (asan, ubsan, lsan)" go test ./sancfg -count=1 -v
# ThreadSanitizer. Go's -race runtime and gcc/clang -fsanitize=thread are two TSan runtimes; on gcc 14.2,
# Go 1.24, kernel 6.17 the combined test binary dies with SIGSEGV at start (seen with and without ASLR off).
# So the check first runs the planted-race binary: a crash at start is UNSUPPORTED, not PASS and not FAIL.
# Only a binary that runs is judged: the planted race must be REPORTED, the reentrant twin must not be.
tsan_bin=$(mktemp -d)/conc.test
if env CGO_CFLAGS='-fsanitize=thread -g -O1' CGO_LDFLAGS='-fsanitize=thread' go test -race -c -o "$tsan_bin" ./conc >/dev/null 2>&1; then
  tsan_run() { TSAN_OPTIONS=halt_on_error=0 "$tsan_bin" -test.run "$1" -test.count=1 2>&1; }
  out=$(tsan_run NonReentrant); rc=$?
  if [ $rc -ge 128 ] && ! echo "$out" | grep -q 'ThreadSanitizer'; then
    echo "UNSUPPORTED tsan reports the planted race (test binary killed by signal $((rc-128)) at start; Go -race and -fsanitize=thread cannot be combined here)"
    echo "UNSUPPORTED tsan quiet on the twin (same reason; a binary that cannot start proves nothing)"
  else
    echo "$out" | grep -q 'WARNING: ThreadSanitizer: data race' && echo "PASS tsan reports the planted race" || { echo "FAIL tsan reports the planted race"; fail=1; }
    out=$(tsan_run ReentrantTwin); rc=$?
    { [ $rc -eq 0 ] && ! echo "$out" | grep -q 'WARNING: ThreadSanitizer'; } && echo "PASS tsan quiet on the twin" || { echo "FAIL tsan quiet on the twin"; fail=1; }
  fi
else
  echo "UNSUPPORTED tsan (go test -race with -fsanitize=thread does not build here)"
fi
# MemorySanitizer needs an MSan-instrumented libc++; only the build is checked here.
if command -v clang >/dev/null 2>&1; then
  step "msan build (clang)"      env CC=clang CGO_CFLAGS='-fsanitize=memory -g' CGO_LDFLAGS='-fsanitize=memory' go build -msan -o /tmp/badlibrun-msan ./cmd/badlibrun
else
  skip "msan build" "clang not found; gcc has no -fsanitize=memory. MSan also needs an MSan-instrumented libc++ to run, so this only checks the build"
fi
exit $fail
