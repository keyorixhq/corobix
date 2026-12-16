#!/usr/bin/env bats
# Unit tests for the pure functions in fuzz-runner.sh.
# The runner returns before main() when FUZZ_RUNNER_LIB is set, so we can source
# it to get the functions without launching a rotation.

setup() {
  FUZZ_RUNNER_LIB=1 source "${BATS_TEST_DIRNAME}/../fuzz-runner.sh"
}

# --- resolve_duration --------------------------------------------------------

@test "resolve_duration falls back to DEFAULT_FUZZTIME when no override" {
  DEFAULT_FUZZTIME=15m
  run resolve_duration FuzzSomething
  [ "$status" -eq 0 ]
  [ "$output" = "15m" ]
}

@test "resolve_duration uses a per-target DURATION_<fn> override" {
  DEFAULT_FUZZTIME=1h
  DURATION_FuzzVerifyReceipt=3h
  run resolve_duration FuzzVerifyReceipt
  [ "$output" = "3h" ]
}

@test "resolve_duration override applies only to the named target" {
  DEFAULT_FUZZTIME=1h
  DURATION_FuzzVerifyReceipt=3h
  run resolve_duration FuzzOther
  [ "$output" = "1h" ]
}

# --- effective_report_mode ---------------------------------------------------

@test "git + pr stays pr (public PR allowed for own code)" {
  SOURCE_MODE=git REPORT_MODE=pr
  run effective_report_mode
  [ "$output" = "pr" ]
}

@test "standalone + pr downgrades to private when CORPUS_REPO is set" {
  SOURCE_MODE=standalone REPORT_MODE=pr CORPUS_REPO=git@github.com:keyorixhq/fuzz-corpus.git
  run effective_report_mode
  [ "$output" = "private" ]
}

@test "standalone + pr downgrades to local when no CORPUS_REPO" {
  SOURCE_MODE=standalone REPORT_MODE=pr CORPUS_REPO=
  run effective_report_mode
  [ "$output" = "local" ]
}

@test "standalone + pr + ALLOW_PR_FOR_STANDALONE=1 stays pr" {
  SOURCE_MODE=standalone REPORT_MODE=pr ALLOW_PR_FOR_STANDALONE=1
  run effective_report_mode
  [ "$output" = "pr" ]
}

@test "git + issue stays issue (public issue allowed for own code)" {
  SOURCE_MODE=git REPORT_MODE=issue
  run effective_report_mode
  [ "$output" = "issue" ]
}

@test "standalone + issue downgrades to private when CORPUS_REPO is set" {
  SOURCE_MODE=standalone REPORT_MODE=issue CORPUS_REPO=git@github.com:keyorixhq/fuzz-corpus.git
  run effective_report_mode
  [ "$output" = "private" ]
}

@test "standalone + issue downgrades to local when no CORPUS_REPO" {
  SOURCE_MODE=standalone REPORT_MODE=issue CORPUS_REPO=
  run effective_report_mode
  [ "$output" = "local" ]
}

@test "standalone + issue + ALLOW_PUBLIC_FOR_STANDALONE=1 stays issue" {
  SOURCE_MODE=standalone REPORT_MODE=issue ALLOW_PUBLIC_FOR_STANDALONE=1
  run effective_report_mode
  [ "$output" = "issue" ]
}

@test "deprecated CRASH_MODE is honored when REPORT_MODE is unset" {
  SOURCE_MODE=git CRASH_MODE=pr
  run effective_report_mode
  [ "$output" = "pr" ]
}

@test "REPORT_MODE wins over a stale CRASH_MODE" {
  SOURCE_MODE=git REPORT_MODE=private CRASH_MODE=pr
  run effective_report_mode
  [ "$output" = "private" ]
}

@test "private stays private for standalone" {
  SOURCE_MODE=standalone REPORT_MODE=private CORPUS_REPO=git@github.com:keyorixhq/fuzz-corpus.git
  run effective_report_mode
  [ "$output" = "private" ]
}

@test "private stays private for git" {
  SOURCE_MODE=git REPORT_MODE=private CORPUS_REPO=git@github.com:keyorixhq/fuzz-corpus.git
  run effective_report_mode
  [ "$output" = "private" ]
}

@test "standalone + local stays local" {
  SOURCE_MODE=standalone REPORT_MODE=local
  run effective_report_mode
  [ "$output" = "local" ]
}

@test "git + local stays local" {
  SOURCE_MODE=git REPORT_MODE=local
  run effective_report_mode
  [ "$output" = "local" ]
}

@test "report mode defaults to local when unset" {
  SOURCE_MODE=git
  run effective_report_mode
  [ "$output" = "local" ]
}

# --- filter_targets ----------------------------------------------------------

@test "filter_targets passes everything through when EXCLUDE is empty" {
  result="$(printf 'p|FuzzA\np|FuzzB\n' | EXCLUDE='' filter_targets)"
  [ "$result" = "$(printf 'p|FuzzA\np|FuzzB')" ]
}

@test "filter_targets drops an excluded func" {
  result="$(printf 'p|FuzzA\np|FuzzB\np|FuzzC\n' | EXCLUDE='FuzzB' filter_targets)"
  [ "$result" = "$(printf 'p|FuzzA\np|FuzzC')" ]
}

@test "filter_targets drops multiple excluded funcs" {
  result="$(printf 'p|FuzzA\np|FuzzB\np|FuzzC\n' | EXCLUDE='FuzzA FuzzC' filter_targets)"
  [ "$result" = "p|FuzzB" ]
}

@test "filter_targets matches whole func names only (no prefix match)" {
  result="$(printf 'p|FuzzJWTParseIDToken\n' | EXCLUDE='FuzzJWT' filter_targets)"
  [ "$result" = "p|FuzzJWTParseIDToken" ]
}

# --- sat_verdict -------------------------------------------------------------

@test "sat_verdict: fewer than 3 runs is warming" {
  run sat_verdict 2 0
  [ "$output" = "warming (2 runs)" ]
}

@test "sat_verdict: 3+ runs with zero growth is SATURATED" {
  run sat_verdict 10 0
  [ "$output" = "SATURATED (+0 over 10 runs)" ]
}

@test "sat_verdict: 3+ runs with growth is active" {
  run sat_verdict 5 7
  [ "$output" = "active (+7 over 5 runs)" ]
}

# --- _stage_crasher (regression: must work from a foreign CWD) ----------------
# Guards the bug where handle_crash passed a module-relative src that no longer
# resolved after push_to_main cd'd into the corpus checkout, so crasher staging
# silently failed while the local findings copy survived.

@test "_stage_crasher stages from an absolute CRASH_SRC when CWD is elsewhere" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  src="$BATS_TEST_TMPDIR/mod/testdata/fuzz/FuzzX"
  mkdir -p "$src"; echo "repro-bytes" > "$src/seed1"
  repo="$BATS_TEST_TMPDIR/corpus-main"; mkdir -p "$repo"
  CORPUS_PROJECT=libs-extra CRASH_PKG=keyorix-libs-extra-fuzz CRASH_FN=FuzzX CRASH_TS=20260913T000000Z
  CRASH_SRC="$src"
  cd "$repo"
  run _stage_crasher
  [ "$status" -eq 0 ]
  [ -f "$repo/crashers/libs-extra/keyorix-libs-extra-fuzz/FuzzX/20260913T000000Z/seed1" ]
}

@test "_stage_crasher fails (non-zero) when CRASH_SRC does not resolve from CWD" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  repo="$BATS_TEST_TMPDIR/corpus-main2"; mkdir -p "$repo"
  CORPUS_PROJECT=libs-extra CRASH_PKG=pkg CRASH_FN=FuzzY CRASH_TS=t
  CRASH_SRC="./does/not/exist"
  cd "$repo"
  run _stage_crasher
  [ "$status" -ne 0 ]
}

@test "_find_repro_dir returns an ABSOLUTE path (locks the relative-src bug)" {
  # The bug: handle_crash resolved src with 'find .', a module-relative path that
  # broke once push_to_main cd'd into the corpus checkout. It must be absolute.
  mod="$BATS_TEST_TMPDIR/mod"
  mkdir -p "$mod/testdata/fuzz/FuzzZ"; echo x > "$mod/testdata/fuzz/FuzzZ/seed"
  cd "$mod"
  run _find_repro_dir FuzzZ
  [ "$status" -eq 0 ]
  [[ "$output" == /* ]] || false                          # absolute, not "./..."
  [ "$output" = "$mod/testdata/fuzz/FuzzZ" ]
}

# --- dur_to_secs -------------------------------------------------------------

@test "dur_to_secs parses h/m/s, combos, and bare integers" {
  run dur_to_secs 15m;    [ "$output" = 900 ]
  run dur_to_secs 2h;     [ "$output" = 7200 ]
  run dur_to_secs 90s;    [ "$output" = 90 ]
  run dur_to_secs 1h30m;  [ "$output" = 5400 ]
  run dur_to_secs 120;    [ "$output" = 120 ]
  run dur_to_secs "";     [ "$output" = 0 ]
}

# --- is_saturated ------------------------------------------------------------
# Helper: seed a target's saturation history + last-run log used by the
# exec-rate-scaled confirmation path.
_seed() {  # _seed <fn> <sat-lines-newline-sep> <ratePerSec> <warmupGoDur>
  STATE_DIR="$BATS_TEST_TMPDIR/state"; LOG_DIR="$BATS_TEST_TMPDIR/logs"
  mkdir -p "$STATE_DIR/sat" "$LOG_DIR"
  printf '%b' "$2" > "$STATE_DIR/sat/$1"
  {
    [ -n "$4" ] && echo "fuzz: elapsed: $4, gathering baseline coverage: 7/7 completed, now fuzzing with 6 workers"
    [ -n "$3" ] && echo "fuzz: elapsed: 30s, execs: 999 ($3/sec)"
    echo "fuzz: elapsed: 15m0s, execs: 9999 (0/sec)"   # final tick is 0/sec — must be skipped
  } > "$LOG_DIR/$1.log"
}

@test "is_saturated: 3+ zero-growth runs is saturated; growth or too-few is not" {
  _seed FuzzSat "0\n0\n0\n" "" ""
  run is_saturated FuzzSat;   [ "$status" -eq 0 ]
  _seed FuzzActive "0\n5\n0\n" "" ""
  run is_saturated FuzzActive; [ "$status" -ne 0 ]
  _seed FuzzWarm "0\n0\n" "" ""       # only 2 runs
  run is_saturated FuzzWarm;  [ "$status" -ne 0 ]
}

@test "is_saturated: CONFIRM_MAX_GROWTH tolerates a trickle, default stays strict" {
  _seed FuzzTrickle "0\n1\n0\n1\n" "" ""
  run is_saturated FuzzTrickle; [ "$status" -ne 0 ]
  CONFIRM_MAX_GROWTH=2 run is_saturated FuzzTrickle; [ "$status" -eq 0 ]
  CONFIRM_MAX_GROWTH=1 run is_saturated FuzzTrickle; [ "$status" -ne 0 ]
}

@test "is_saturated: CONFIRM_WINDOW judges only the last N runs and needs N of them" {
  _seed FuzzLate "9\n9\n0\n0\n0\n0\n0\n" "" ""
  run is_saturated FuzzLate; [ "$status" -ne 0 ]                       # whole history has growth
  CONFIRM_WINDOW=5 run is_saturated FuzzLate; [ "$status" -eq 0 ]     # last 5 are flat
  CONFIRM_WINDOW=6 run is_saturated FuzzLate; [ "$status" -ne 0 ]     # one early 9 enters the window
  _seed FuzzShort "0\n0\n0\n" "" ""
  CONFIRM_WINDOW=5 run is_saturated FuzzShort; [ "$status" -ne 0 ]    # fewer runs than the window
}

@test "is_saturated: a non-numeric CONFIRM_WINDOW or CONFIRM_MAX_GROWTH falls back to the strict default" {
  _seed FuzzBad "0\n1\n0\n" "" ""
  CONFIRM_WINDOW=abc CONFIRM_MAX_GROWTH=x run is_saturated FuzzBad; [ "$status" -ne 0 ]
}

# --- resolve_duration: exec-rate-scaled confirmation slices -------------------

@test "resolve_duration: REWEIGHT off keeps the configured budget even when saturated" {
  _seed FuzzX "0\n0\n0\n" 50000 1s
  DEFAULT_FUZZTIME=15m REWEIGHT_CONFIRM=off run resolve_duration FuzzX
  [ "$output" = 15m ]
}

@test "resolve_duration: saturated fast parser collapses to a short exec-budgeted slice" {
  _seed FuzzFast "0\n0\n0\n" 50000 1s      # 5,000,000 / 50,000 = 100s; floor 10s; min 60s
  DEFAULT_FUZZTIME=15m REWEIGHT_CONFIRM=on run resolve_duration FuzzFast
  [ "$output" = 100s ]
}

@test "resolve_duration: saturated slow/crypto target stays proportionally longer (capped)" {
  _seed FuzzSlow "0\n0\n0\n" 5000 16s      # 5,000,000 / 5,000 = 1000s; warmup floor 160s
  DURATION_FuzzSlow=3h REWEIGHT_CONFIRM=on run resolve_duration FuzzSlow
  [ "$output" = 1000s ]
}

@test "resolve_duration: CONFIRM_MIN_SLICE is the absolute floor" {
  _seed FuzzTiny "0\n0\n0\n" 100000000 1s  # budget rounds to ~0s -> clamped to min
  DEFAULT_FUZZTIME=15m REWEIGHT_CONFIRM=on CONFIRM_MIN_SLICE=60 run resolve_duration FuzzTiny
  [ "$output" = 60s ]
}

@test "resolve_duration: confirmation never exceeds the configured budget" {
  _seed FuzzShortCfg "0\n0\n0\n" 50000 1s  # budget 100s but configured is only 30s
  DEFAULT_FUZZTIME=30s REWEIGHT_CONFIRM=on run resolve_duration FuzzShortCfg
  [ "$output" = 30s ]
}

@test "resolve_duration: a still-active target keeps its full configured budget" {
  _seed FuzzGrowing "0\n5\n0\n" 50000 1s
  DEFAULT_FUZZTIME=15m REWEIGHT_CONFIRM=on run resolve_duration FuzzGrowing
  [ "$output" = 15m ]
}

@test "resolve_duration: saturated but no measured rate falls back to configured (fail-safe)" {
  _seed FuzzNoRate "0\n0\n0\n" "" ""       # no exec-rate tick in the log
  DEFAULT_FUZZTIME=15m REWEIGHT_CONFIRM=on run resolve_duration FuzzNoRate
  [ "$output" = 15m ]
}

# --- reproducer_reverifies (crash re-verify guard) ---------------------------

@test "reproducer_reverifies: replay re-fails -> REAL crash (returns 0)" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  go() { return 1; }                       # stub: the saved input fails on replay
  run reproducer_reverifies FuzzX ./pkg
  [ "$status" -eq 0 ]
}

@test "reproducer_reverifies: replay passes -> TRANSIENT (returns nonzero)" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  go() { return 0; }                       # stub: replays clean
  REVERIFY_RUNS=1 run reproducer_reverifies FuzzX ./pkg
  [ "$status" -ne 0 ]
}

@test "reproducer_reverifies: ANY failure across REVERIFY_RUNS counts as reproduced" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  go() {                                    # fail only on the 2nd of 3 replays
    local c="$BATS_TEST_TMPDIR/goc" n
    n=$(( $(cat "$c" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$c"
    [ "$n" -eq 2 ] && return 1 || return 0
  }
  REVERIFY_RUNS=3 run reproducer_reverifies FuzzX ./pkg
  [ "$status" -eq 0 ]
}

@test "reproducer_reverifies: all REVERIFY_RUNS clean -> transient" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  go() { return 0; }
  REVERIFY_RUNS=3 run reproducer_reverifies FuzzX ./pkg
  [ "$status" -ne 0 ]
}

# --- cold single-input replay classification (a fake `go` on PATH) -----------
# $FAKE_GO_PLAN holds one exit code per line, consumed one per `go` call; every call's
# arguments land in $FAKE_GO_CALLS. A failing call prints a Go-style failure line.

_fake_go() {
  mkdir -p "$BATS_TEST_TMPDIR/bin" "$BATS_TEST_TMPDIR/logs"
  export FAKE_GO_PLAN="$BATS_TEST_TMPDIR/plan" FAKE_GO_CALLS="$BATS_TEST_TMPDIR/calls"
  printf '%b' "$1" >"$FAKE_GO_PLAN"; : >"$FAKE_GO_CALLS"
  cat >"$BATS_TEST_TMPDIR/bin/go" <<'EOF'
#!/bin/sh
echo "$*" >> "$FAKE_GO_CALLS"
n=$(wc -l < "$FAKE_GO_CALLS" | tr -d ' ')
rc=$(sed -n "${n}p" "$FAKE_GO_PLAN")
if [ "$rc" = 1 ]; then printf '    budget.go:42: RESGUARD alloc_bytes 1500000 > 1400000\n--- FAIL: FuzzX/abc123\n'; fi
if [ "$rc" = 0 ]; then printf '=== RUN   FuzzX/abc123\n    --- PASS: FuzzX/abc123 (0.00s)\n'; fi
if [ "$rc" = z ]; then rc=0; echo "testing: warning: no tests to run"; fi
exit "${rc:-0}"
EOF
  chmod +x "$BATS_TEST_TMPDIR/bin/go"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  LOG_DIR="$BATS_TEST_TMPDIR/logs"
  new_repro_files() { echo "/w/testdata/fuzz/FuzzX/abc123"; }
}

@test "cold replay: fails 2 of 2 -> deterministic, real crash, failing line kept" {
  _fake_go '1\n1\n'
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 0 ]
  [ "$REVERIFY_CLASS" = deterministic ]
  [ "$REVERIFY_MSG" = "budget.go:42: RESGUARD alloc_bytes 1500000 > 1400000" ]
  [ "$(wc -l <"$FAKE_GO_CALLS")" -eq 2 ]
  grep -qF -- '-run=^FuzzX$/^abc123$ -count=1' "$FAKE_GO_CALLS"
}

@test "cold replay: passes 2 of 2 and the whole-function replay passes -> transient" {
  _fake_go '0\n0\n0\n'
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -ne 0 ]
  [ "$REVERIFY_CLASS" = transient ]
  [ "$(wc -l <"$FAKE_GO_CALLS")" -eq 3 ]
  ! sed -n 3p "$FAKE_GO_CALLS" | grep -q -- '-count=1'
}

@test "cold replay: fails 1 of 2 -> flaky; the whole-function replay then decides" {
  _fake_go '0\n1\n0\n'
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -ne 0 ]
  [ "$REVERIFY_CLASS" = flaky ]
  [ "$REVERIFY_MSG" = "budget.go:42: RESGUARD alloc_bytes 1500000 > 1400000" ]
  [ "$(wc -l <"$FAKE_GO_CALLS")" -eq 3 ]
  _fake_go '1\n0\n1\n'
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 0 ]      # the whole-function replay failed too: a real crash, as before
  [ "$REVERIFY_CLASS" = flaky ]
}

@test "cold replay: no reproducer file -> class none, whole-function replay only" {
  _fake_go '0\n'
  new_repro_files() { :; }
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -ne 0 ]
  [ "$REVERIFY_CLASS" = none ]
  [ "$(wc -l <"$FAKE_GO_CALLS")" -eq 1 ]
  ! grep -q -- '-count=1' "$FAKE_GO_CALLS"
}

@test "cold replay: a replay that matched zero tests (exit 0, no PASS line) is NOT a pass" {
  _fake_go 'z\nz\n'
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 0 ]
  [ "$REVERIFY_CLASS" = deterministic ]
  [ "$(wc -l <"$FAKE_GO_CALLS")" -eq 2 ]
  _fake_go 'z\n0\n0\n'
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$REVERIFY_CLASS" = flaky ]
}

@test "cold replay: exactly one PASS line is still a pass, and the cold replays run with -v" {
  _fake_go '0\n0\n0\n'
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -ne 0 ]
  [ "$REVERIFY_CLASS" = transient ]
  [ "$(grep -c -- '-count=1 -v' "$FAKE_GO_CALLS")" -eq 2 ]
}

@test "cold replay: a real failure is unchanged (class, message, exit)" {
  _fake_go '1\n0\n0\n'
  rc=0; classify_cold_replay FuzzX ./pkg abc123 || rc=$?
  [ "$rc" -eq 0 ]
  [ "$REVERIFY_CLASS" = flaky ]
  [ "$REVERIFY_MSG" = "budget.go:42: RESGUARD alloc_bytes 1500000 > 1400000" ]
}

@test "cold replay: tags and ENV_<fn> are applied to the cold replays as before" {
  _fake_go '0\n0\n'
  cat >"$BATS_TEST_TMPDIR/bin/go" <<'EOF'
#!/bin/sh
echo "$* | KX_T=${KX_T:-}" >> "$FAKE_GO_CALLS"
printf '    --- PASS: FuzzX/abc123 (0.00s)\n'
EOF
  target_tags() { echo "faultops"; }
  target_env() { TARGET_ENV=(KX_T=on); }
  classify_cold_replay FuzzX ./pkg abc123 || true
  [ "$(grep -c -- '-tags' "$FAKE_GO_CALLS")" -eq 2 ]
  [ "$(grep -c -- 'KX_T=on' "$FAKE_GO_CALLS")" -eq 2 ]
}

# --- whole-function replay timeout vs saved inputs replayed alone (CRBX-REVERIFY-2) ----
# A `go` stub on PATH: the whole replay (-run=^Fn$) answers $RV/whole (timeout|fail|pass); a
# single-input replay (-run=^Fn$/^name$) answers $RV/in.<name> (pass|fail|hang|none, default
# pass). `none` is Go's silent "matched no test": exit 0 and no "--- PASS: Fn/name" line.
# Every call logs its args and the tag/env it saw to $RV/calls.

_rv_setup() {
  RV="$BATS_TEST_TMPDIR/rv"; mkdir -p "$RV" "$BATS_TEST_TMPDIR/bin" "$BATS_TEST_TMPDIR/logs" "$BATS_TEST_TMPDIR/state"
  export RV; STATE_DIR="$BATS_TEST_TMPDIR/state"; LOG_DIR="$BATS_TEST_TMPDIR/logs"
  mkdir -p "$BATS_TEST_TMPDIR/mod/testdata/fuzz/FuzzX"
  for n in $1; do echo input > "$BATS_TEST_TMPDIR/mod/testdata/fuzz/FuzzX/$n"; done
  echo "$2" > "$RV/whole"
  cat >"$BATS_TEST_TMPDIR/bin/go" <<'EOF'
#!/bin/sh
for a in "$@"; do case "$a" in -run=*) run="${a#-run=}" ;; esac; done
echo "$* | KX_T=${KX_T:-}" >> "$RV/calls"
case "$run" in
  *'$/^'*) name="${run#*/^}"; name="${name%\$}"; mode="$(cat "$RV/in.$name" 2>/dev/null || echo pass)"
    case "$mode" in
      pass) printf '=== RUN   FuzzX/%s\n    --- PASS: FuzzX/%s (0.00s)\n' "$name" "$name"; exit 0 ;;
      fail) printf '    x.go:1: boom\n    --- FAIL: FuzzX/%s (0.00s)\n' "$name"; exit 1 ;;
      hang) echo "panic: test timed out after 2m0s"; exit 1 ;;
      none) echo "testing: warning: no tests to run"; exit 0 ;;
    esac ;;
  *) case "$(cat "$RV/whole")" in
       timeout) echo "panic: test timed out after 2m0s"; exit 1 ;;
       fail) echo "--- FAIL: FuzzX"; exit 1 ;;
       *) exit 0 ;;
     esac ;;
esac
EOF
  chmod +x "$BATS_TEST_TMPDIR/bin/go"; PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  new_repro_files() { :; }     # no new file: skip the cold pass, test the whole-replay path only
  log() { :; }; notify() { echo "NOTIFY $*" >> "$RV/notes"; }
  cd "$BATS_TEST_TMPDIR/mod"
}

@test "reverify timeout: whole replay times out, every saved input passes alone -> suppressed, counter line written" {
  _rv_setup "seed1 seed2 seed3" timeout
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 1 ]
  [ "$REVERIFY_SUPPRESSED" = 1 ] && [ "$REVERIFY_SUPPRESSED_INPUTS" = 3 ]
  [ "$(wc -l <"$STATE_DIR/reverify-suppressed.log")" -eq 1 ]
  IFS=$'\t' read -r ts tgt n secs ep <"$STATE_DIR/reverify-suppressed.log"
  [[ "$ts" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$ ]]
  [ "$tgt" = FuzzX ] && [ "$n" = 3 ] && [[ "$secs" =~ ^[0-9]+$ ]] && [[ "$ep" =~ ^[0-9]+$ ]]
  grep -qF 'panic: test timed out' "$LOG_DIR/FuzzX.reverify.log"      # the evidence stays in the log
}

@test "reverify timeout: one saved input fails alone -> REAL crash, nothing counted" {
  _rv_setup "seed1 seed2" timeout; echo fail > "$RV/in.seed2"
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 0 ]
  [ ! -e "$STATE_DIR/reverify-suppressed.log" ]
}

@test "reverify timeout: one saved input hangs alone -> REAL crash, nothing counted" {
  _rv_setup "seed1 seed2" timeout; echo hang > "$RV/in.seed1"
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 0 ]
  [ ! -e "$STATE_DIR/reverify-suppressed.log" ]
}

@test "reverify timeout: a single-input replay that ran no test is NOT clean (silent zero-match) -> REAL crash" {
  _rv_setup "seed1 seed2" timeout; echo none > "$RV/in.seed2"
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 0 ]
  [ ! -e "$STATE_DIR/reverify-suppressed.log" ]
}

@test "reverify timeout: no reproducer dir, or an empty one -> REAL crash, nothing counted" {
  _rv_setup "" timeout
  rc=0; reproducer_reverifies FuzzNoDir ./pkg || rc=$?
  [ "$rc" -eq 0 ]
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?     # FuzzX dir exists but holds no file
  [ "$rc" -eq 0 ]
  [ ! -e "$STATE_DIR/reverify-suppressed.log" ]
}

@test "reverify: plain failure of the whole replay (no timeout) -> REAL crash, saved inputs not even tried" {
  _rv_setup "seed1 seed2" fail
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 0 ]
  [ "$(wc -l <"$RV/calls")" -eq 1 ]
  [ ! -e "$STATE_DIR/reverify-suppressed.log" ]
}

@test "reverify: whole replay passes -> transient as before, no counter line" {
  _rv_setup "seed1 seed2" pass
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 1 ] && [ "$REVERIFY_SUPPRESSED" = 0 ]
  [ ! -e "$STATE_DIR/reverify-suppressed.log" ]
}

@test "reverify timeout: with REVERIFY_RUNS=3 one suppressed case writes ONE counter line; a later real failure writes none" {
  _rv_setup "seed1" timeout
  rc=0; REVERIFY_RUNS=3 reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 1 ]
  [ "$(wc -l <"$STATE_DIR/reverify-suppressed.log")" -eq 1 ]
  rm "$STATE_DIR/reverify-suppressed.log"; echo fail > "$RV/in.seed1"
  rc=0; REVERIFY_RUNS=3 reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 0 ]
  [ ! -e "$STATE_DIR/reverify-suppressed.log" ]
}

@test "reverify timeout: the single-input replays get the same -tags and ENV_<fn> as the whole replay" {
  _rv_setup "seed1 seed2" timeout
  FUZZ_TAGS_FuzzX=kx_fast; ENV_FuzzX="KX_T=on BAD"
  rc=0; reproducer_reverifies FuzzX ./pkg || rc=$?
  [ "$rc" -eq 1 ]
  [ "$(wc -l <"$RV/calls")" -eq 3 ]                         # 1 whole + 2 single
  [ "$(grep -c -- '-tags kx_fast' "$RV/calls")" -eq 3 ]
  [ "$(grep -c 'KX_T=on$' "$RV/calls")" -eq 3 ]
  [ "$(grep -F -- '/^seed' "$RV/calls" | grep -c -- '-tags kx_fast .*KX_T=on$')" -eq 2 ]
}

@test "reverify timeout: the single-input pattern is anchored, escaped, and uses REVERIFY_INPUT_TIMEOUT" {
  _rv_setup "seed1 a.b" timeout
  reproducer_reverifies FuzzX ./pkg || true
  grep -qF -- '-run=^FuzzX$/^seed1$ ' "$RV/calls"
  grep -qF -- '-run=^FuzzX$/^a\.b$ ' "$RV/calls"
  grep -qF -- '-timeout=2m ' "$RV/calls"
  REVERIFY_INPUT_TIMEOUT=7s; : >"$RV/calls"; reproducer_reverifies FuzzX ./pkg || true
  grep -qF -- '-timeout=7s' "$RV/calls"
}

# The pattern against REAL `go test` on a real fuzz target: exactly one subtest per saved input
# (a1 must not also select a1b), regexp metacharacters in file names are escaped, and a name Go
# cannot select ("sp ace" matches no subtest and `go test` still exits 0) is not clean.
_rv_real_fixture() {
  command -v go >/dev/null || skip "go not installed"
  FX="$BATS_TEST_TMPDIR/fx"; mkdir -p "$FX/testdata/fuzz/FuzzX" "$BATS_TEST_TMPDIR/logs" "$BATS_TEST_TMPDIR/state"
  printf 'module fx\n\ngo 1.21\n' >"$FX/go.mod"
  printf 'package fx\n\nimport "testing"\n\nfunc FuzzX(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) {}) }\n' >"$FX/fx_test.go"
  for n in "$@"; do printf 'go test fuzz v1\n[]byte("x")\n' >"$FX/testdata/fuzz/FuzzX/$n"; done
  STATE_DIR="$BATS_TEST_TMPDIR/state"; LOG_DIR="$BATS_TEST_TMPDIR/logs"; log() { :; }
  cd "$FX"
}

@test "single-input pattern on a real fuzz target: exactly one test per input, odd names included" {
  _rv_real_fixture a1 a1b weird.name 'p+lus' 'h#sh'
  run go test . -run='^FuzzX$/^a1$' -count=1 -v
  [ "$status" -eq 0 ]
  [ "$(grep -cE '^[[:space:]]*--- PASS: FuzzX/' <<<"$output")" -eq 1 ]
  grep -qE -- '--- PASS: FuzzX/a1 ' <<<"$output"
  _saved_inputs_replay_clean FuzzX .
  [ "$REVERIFY_SUPPRESSED_INPUTS" -eq 5 ]
}

@test "single-input pattern on a real fuzz target: a name that matches no test passes silently in go, but is NOT clean here" {
  _rv_real_fixture a1 'sp ace'
  run go test . -run='^FuzzX$/^sp ace$' -count=1 -v
  [ "$status" -eq 0 ]                                              # the hazard: exit 0 ...
  [ "$(grep -cE '^[[:space:]]*--- PASS: FuzzX/' <<<"$output")" -eq 0 ]   # ... and no test ran
  ! _saved_inputs_replay_clean FuzzX .
}

@test "reverify_suppressed_summary: counts the last 7 days only, names the top target; empty when none" {
  STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$STATE_DIR"
  [ -z "$(reverify_suppressed_summary 7)" ]
  now="$(date -u +%s)"
  { printf 'x\tFuzzA\t3\t40\t%s\n' "$((now - 10*86400))"
    printf 'x\tFuzzA\t3\t40\t%s\n' "$((now - 3600))"
    printf 'x\tFuzzB\t2\t30\t%s\n' "$((now - 7200))"
    printf 'x\tFuzzB\t2\t30\t%s\n' "$((now - 86400))"; } >"$STATE_DIR/reverify-suppressed.log"
  [ "$(reverify_suppressed_summary 7)" = "3 reverify timeouts suppressed in 7 days: top target FuzzB (2)" ]
  [ "$(reverify_suppressed_summary 30)" = "4 reverify timeouts suppressed in 30 days: top target FuzzA (2)" ]
}

@test "reverify_suppressed_notice: logs and notifies once per 24h, silent when nothing was suppressed" {
  STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$STATE_DIR"; RV="$BATS_TEST_TMPDIR"
  log() { echo "LOG $*" >> "$RV/notes"; }; notify() { echo "NOTIFY $*" >> "$RV/notes"; }
  reverify_suppressed_notice; [ ! -e "$RV/notes" ]
  record_reverify_suppressed FuzzA 4 55
  reverify_suppressed_notice
  grep -q '^LOG 1 reverify timeouts suppressed in 7 days: top target FuzzA (1)' "$RV/notes"
  grep -q '^NOTIFY 1 reverify timeouts suppressed in 7 days: top target FuzzA (1)' "$RV/notes"
  : >"$RV/notes"; reverify_suppressed_notice; [ ! -s "$RV/notes" ]       # same day: nothing more
  echo 1 >"$STATE_DIR/last-reverify-suppressed-notice"; reverify_suppressed_notice
  [ -s "$RV/notes" ]                                                      # a day later: again
}

@test "fuzz-runner.sh --suppressed: read-only report from STATE_DIR, no rotation started" {
  mkdir -p "$BATS_TEST_TMPDIR/st" "$BATS_TEST_TMPDIR/m"
  printf 'MODULE_DIR=%s\nSTATE_DIR=%s\nLOG_DIR=%s\n' "$BATS_TEST_TMPDIR/m" "$BATS_TEST_TMPDIR/st" "$BATS_TEST_TMPDIR/lg" >"$BATS_TEST_TMPDIR/fuzz.conf"
  run env -u FUZZ_RUNNER_LIB FUZZ_CONF="$BATS_TEST_TMPDIR/fuzz.conf" bash "${BATS_TEST_DIRNAME}/../fuzz-runner.sh" --suppressed
  [ "$status" -eq 0 ]
  [[ "$output" == "0 reverify timeouts suppressed in 7 days"* ]]
  printf 'x\tFuzzA\t3\t40\t%s\n' "$(date -u +%s)" >"$BATS_TEST_TMPDIR/st/reverify-suppressed.log"
  run env -u FUZZ_RUNNER_LIB FUZZ_CONF="$BATS_TEST_TMPDIR/fuzz.conf" bash "${BATS_TEST_DIRNAME}/../fuzz-runner.sh" --suppressed 7
  [ "$status" -eq 0 ]
  [[ "$output" == "1 reverify timeouts suppressed in 7 days: top target FuzzA (1)"* ]]
  [[ "$output" == *"FuzzA  inputs=3  secs=40"* ]]
  run env -u FUZZ_RUNNER_LIB FUZZ_CONF="$BATS_TEST_TMPDIR/fuzz.conf" bash "${BATS_TEST_DIRNAME}/../fuzz-runner.sh" --suppressed abc
  [ "$status" -eq 2 ]
  [ ! -d "$BATS_TEST_TMPDIR/lg/FuzzA" ]
}

# recurring_setup: two quarantined reproducers with one signature, both message paths stubbed into one file
recurring_setup() {
  FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"; STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$STATE_DIR"
  sig="${1:-budget.go RESGUARD alloc_bytes}"
  for d in 1 2; do mkdir -p "$FINDINGS_DIR/FuzzA/unverified-$d"; echo "$sig" >"$FINDINGS_DIR/FuzzA/unverified-$d/signature.txt"; done
  : >"$BATS_TEST_TMPDIR/alerts"
  notify_alert() { echo "ACTION $1" >> "$BATS_TEST_TMPDIR/alerts"; }
  notify() { echo "PLAIN prio=$2 $1" >> "$BATS_TEST_TMPDIR/alerts"; }
  log() { :; }
  KNOWN_FIXED_FILE="$BATS_TEST_TMPDIR/no-such-file"
}

@test "report_recurring_unverified: deterministic or flaky cold replay of an unknown failure asks for action (fya first)" {
  recurring_setup
  report_recurring_unverified FuzzA "$sig" deterministic "budget.go:42: boom"
  grep -q "^ACTION fya: FuzzA: " "$BATS_TEST_TMPDIR/alerts"
  grep -q "deterministic on cold replay (budget.go:42: boom)" "$BATS_TEST_TMPDIR/alerts"
  grep -q "Next: triage it" "$BATS_TEST_TMPDIR/alerts"
  rm "$STATE_DIR/recurring-FuzzA"; : >"$BATS_TEST_TMPDIR/alerts"
  report_recurring_unverified FuzzA "$sig" flaky "budget.go:42: boom"
  grep -q "^ACTION fya: " "$BATS_TEST_TMPDIR/alerts"
  grep -q "intermittent on cold single-input replay (1 of 2 failed: budget.go:42: boom)" "$BATS_TEST_TMPDIR/alerts"
}

@test "report_recurring_unverified: transient or not-replayed is a plain line, no fya, nothing to do" {
  recurring_setup
  report_recurring_unverified FuzzA "$sig" transient ""
  grep -q "^PLAIN prio=2 FuzzA: " "$BATS_TEST_TMPDIR/alerts"
  grep -q "both cold single-input replays passed, so it depends on timing or load" "$BATS_TEST_TMPDIR/alerts"
  grep -q "Not a finding yet" "$BATS_TEST_TMPDIR/alerts"
  ! grep -q "fya:" "$BATS_TEST_TMPDIR/alerts"
  ! grep -q "^ACTION" "$BATS_TEST_TMPDIR/alerts"
  rm "$STATE_DIR/recurring-info-FuzzA"; : >"$BATS_TEST_TMPDIR/alerts"
  report_recurring_unverified FuzzA "$sig" none ""
  grep -q "not replayed cold, class unknown" "$BATS_TEST_TMPDIR/alerts"
  ! grep -q "fya:" "$BATS_TEST_TMPDIR/alerts"
}

@test "report_recurring_unverified: one message per target and kind per 24h, across signatures; plain and action do not suppress each other" {
  recurring_setup
  for s in sigA sigB; do for d in 1 2; do
    mkdir -p "$FINDINGS_DIR/FuzzA/unverified-$s$d"; echo "x.go $s" >"$FINDINGS_DIR/FuzzA/unverified-$s$d/signature.txt"
  done; done
  report_recurring_unverified FuzzA "x.go sigA" deterministic ""
  report_recurring_unverified FuzzA "x.go sigB" deterministic ""     # other signature, same target, same kind, same day
  [ "$(wc -l <"$BATS_TEST_TMPDIR/alerts")" -eq 1 ]
  report_recurring_unverified FuzzA "x.go sigA" transient ""         # a plain line is another kind: it is not swallowed
  [ "$(wc -l <"$BATS_TEST_TMPDIR/alerts")" -eq 2 ]
  echo "$(( $(date -u +%s) - 90000 )) x.go sigA" >"$STATE_DIR/recurring-FuzzA"   # last action message 25h ago
  report_recurring_unverified FuzzA "x.go sigA" deterministic ""
  [ "$(wc -l <"$BATS_TEST_TMPDIR/alerts")" -eq 3 ]
}

@test "report_recurring_unverified: a known fixed signature before its fix reached main is a plain line naming the fix" {
  recurring_setup "budget.go RESGUARD pgx_copy:"
  printf 'FuzzA\tbudget.go RESGUARD pgx_copy:\tkeyorix#5413\tKFZ-2026-999\t29991231T000000Z\tcalibrated\n' >"$BATS_TEST_TMPDIR/known.tsv"
  KNOWN_FIXED_FILE="$BATS_TEST_TMPDIR/known.tsv"
  report_recurring_unverified FuzzA "$sig" transient ""
  grep -q "^PLAIN prio=2 FuzzA: known failure, nothing to do" "$BATS_TEST_TMPDIR/alerts"
  grep -q "keyorix#5413, record KFZ-2026-999" "$BATS_TEST_TMPDIR/alerts"
  ! grep -q "fya:" "$BATS_TEST_TMPDIR/alerts"
}

@test "report_recurring_unverified: a known fixed signature after the fix is BACK, asks for action even if the cold replay passed" {
  recurring_setup "budget.go RESGUARD pgx_copy:"
  printf 'FuzzA\tbudget.go RESGUARD pgx_copy:\tkeyorix#5413\t-\t20200101T000000Z\tcalibrated\n' >"$BATS_TEST_TMPDIR/known.tsv"
  KNOWN_FIXED_FILE="$BATS_TEST_TMPDIR/known.tsv"
  report_recurring_unverified FuzzA "$sig" transient ""
  grep -q "^ACTION fya: FuzzA: a failure that was fixed is BACK" "$BATS_TEST_TMPDIR/alerts"
  grep -q "update its checkout" "$BATS_TEST_TMPDIR/alerts"
}

@test "report_recurring_unverified: a signature listed with no fixed_after is known and tracked, a plain line; another signature in the file does not match" {
  recurring_setup
  printf '# comment\nFuzzA\tother sig\tkeyorix#1\t-\t20200101T000000Z\tn\nFuzzA\t%s\tkeyorix#2\tKFZ-1\t\ttracked only\n' "$sig" >"$BATS_TEST_TMPDIR/known.tsv"
  KNOWN_FIXED_FILE="$BATS_TEST_TMPDIR/known.tsv"
  report_recurring_unverified FuzzA "$sig" transient ""
  grep -q "known failure, nothing to do" "$BATS_TEST_TMPDIR/alerts"
  grep -q "keyorix#2, record KFZ-1" "$BATS_TEST_TMPDIR/alerts"
  ! grep -q "keyorix#1" "$BATS_TEST_TMPDIR/alerts"
}

@test "known-fixed table in ops/: every data row has 6 tab-separated fields and a valid fixed_after" {
  f="${BATS_TEST_DIRNAME}/../ops/known-fixed-signatures.tsv"
  [ -r "$f" ] || skip "the table is private (ops/ is not mirrored to the public repo)"
  run awk -F'\t' '/^#/ {next} NF != 6 {print "bad field count line " NR; bad=1} $5 != "" && $5 !~ /^[0-9]{8}T[0-9]{6}Z$/ {print "bad fixed_after line " NR; bad=1} END {exit bad}' "$f"
  [ "$status" -eq 0 ]
}

# --- minimize-time cap (MINIMIZE_CAP) ----------------------------------------
# `go` is stubbed as a shell function throughout: these tests pin the runner's
# own decisions (measure, cache, threshold, flag spelling per launch path), not
# Go itself. `[[ ]] || false`: under bash 3.2 a bare [[ ]] that isn't a
# test's last command never fails it (errexit ignores [[ ]]), so it would pass
# vacuously. The real nm distance was checked by hand against a real
# instrumented binary (keyorix internal/csvsafe = 5461 bytes).

_fake_nm() {   # go tool nm output with the two counter symbols 0x1555 = 5461 apart
  printf '%s\n' \
    ' 102479340 D internal/fuzz._counters' \
    ' 10247a895 D internal/fuzz._ecounters' \
    ' 1000 T main.main'
}

@test "mapsize_of_bin: distance between _counters and _ecounters" {
  go() { [ "$1 $2" = "tool nm" ] && _fake_nm; }
  run mapsize_of_bin /fake.test
  [ "$status" -eq 0 ]
  [ "$output" = "5461" ]
}

@test "mapsize_of_bin: uninstrumented binary (no counters) -> empty, not an error" {
  go() { printf ' 1000 T main.main\n'; }
  run mapsize_of_bin /fake.test
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "minimize_cap_for: MINIMIZE_CAP off -> no flag even for a huge map" {
  pkg_map_bytes() { echo 479378; }
  MINIMIZE_CAP=off run minimize_cap_for example.com/m/internal/core
  [ -z "$output" ]
}

@test "minimize_cap_for: over threshold -> default 100x" {
  pkg_map_bytes() { echo 479378; }
  MINIMIZE_CAP=on run minimize_cap_for example.com/m/internal/core
  [ "$output" = "100x" ]
}

@test "minimize_cap_for: under threshold (csvsafe-sized) -> no flag" {
  pkg_map_bytes() { echo 5461; }
  MINIMIZE_CAP=on run minimize_cap_for example.com/m/internal/csvsafe
  [ -z "$output" ]
}

@test "minimize_cap_for: exactly at threshold -> no flag (strictly greater)" {
  pkg_map_bytes() { echo 100000; }
  MINIMIZE_CAP=on MINIMIZE_CAP_THRESHOLD=100000 run minimize_cap_for p
  [ -z "$output" ]
}

@test "minimize_cap_for: slow target (rate below MINIMIZE_SLOW_RATE) -> 10x even for a small map" {
  pkg_map_bytes() { echo 5461; }
  measured_exec_rate() { echo 13; }
  MINIMIZE_CAP=on run minimize_cap_for example.com/m/p FuzzSlow
  [ "$output" = "10x" ]
}

@test "minimize_cap_for: slow target and huge map -> the slow cap wins (smaller)" {
  pkg_map_bytes() { echo 479378; }
  measured_exec_rate() { echo 1; }
  MINIMIZE_CAP=on run minimize_cap_for example.com/m/internal/core FuzzSlow
  [ "$output" = "10x" ]
}

@test "minimize_cap_for: fast target, small map -> no flag" {
  pkg_map_bytes() { echo 5461; }
  measured_exec_rate() { echo 5000; }
  MINIMIZE_CAP=on run minimize_cap_for example.com/m/p FuzzFast
  [ -z "$output" ]
}

@test "minimize_cap_for: unknown rate (0) falls back to the map-size rule" {
  pkg_map_bytes() { echo 479378; }
  measured_exec_rate() { echo 0; }
  MINIMIZE_CAP=on run minimize_cap_for example.com/m/internal/core FuzzNew
  [ "$output" = "100x" ]
}

@test "minimize_cap_for: slow-rate cap is tunable" {
  pkg_map_bytes() { echo 5461; }
  measured_exec_rate() { echo 50; }
  MINIMIZE_CAP=on MINIMIZE_SLOW_RATE=40 run minimize_cap_for p FuzzMid
  [ -z "$output" ]
  MINIMIZE_CAP=on MINIMIZE_SLOW_RATE=100 MINIMIZE_SLOW_VALUE=0 run minimize_cap_for p FuzzMid
  [ "$output" = "0" ]
}

@test "minimize_cap_for: unknown size -> no flag (fail-safe)" {
  pkg_map_bytes() { :; }
  MINIMIZE_CAP=on run minimize_cap_for p
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "minimize_cap_for: custom value and threshold are honored" {
  pkg_map_bytes() { echo 60000; }
  MINIMIZE_CAP=on MINIMIZE_CAP_THRESHOLD=50000 MINIMIZE_CAP_VALUE=10x run minimize_cap_for p
  [ "$output" = "10x" ]
}

@test "pkg_map_bytes: FUZZ_PREBUILT reads the generation's mapsizes.tsv (no build)" {
  PREBUILT_DIR="$BATS_TEST_TMPDIR/pb"; PREBUILT_ACTIVE_SHA=abc; FUZZ_PREBUILT=1
  mkdir -p "$PREBUILT_DIR/abc"
  printf 'example.com/m/internal/core\t479378\n' > "$PREBUILT_DIR/abc/mapsizes.tsv"
  go() { echo "UNEXPECTED go $*" >&2; return 1; }
  run pkg_map_bytes example.com/m/internal/core
  [ "$output" = "479378" ]
}

@test "pkg_map_bytes: go-test mode measures once per source key, then serves the cache" {
  STATE_DIR="$BATS_TEST_TMPDIR/state"; LOG_DIR="$BATS_TEST_TMPDIR"; FUZZ_PREBUILT=0
  prebuilt_key() { echo key1; }
  go() {
    case "$1 $2" in
      "test -c") echo x >> "$BATS_TEST_TMPDIR/builds"; : > "${@: -2:1}" ;;  # -o <tmp>: create it
      "tool nm") _fake_nm ;;
    esac
  }
  run pkg_map_bytes example.com/m/internal/core
  [ "$output" = "5461" ]
  run pkg_map_bytes example.com/m/internal/core
  [ "$output" = "5461" ]
  [ "$(wc -l < "$BATS_TEST_TMPDIR/builds")" -eq 1 ]
}

@test "pkg_map_bytes: a failed instrumented build is cached as unknown (no rebuild loop)" {
  STATE_DIR="$BATS_TEST_TMPDIR/state2"; LOG_DIR="$BATS_TEST_TMPDIR"; FUZZ_PREBUILT=0
  prebuilt_key() { echo key1; }
  go() { echo x >> "$BATS_TEST_TMPDIR/builds2"; return 1; }
  run pkg_map_bytes p
  [ -z "$output" ]
  run pkg_map_bytes p
  [ -z "$output" ]
  [ "$(wc -l < "$BATS_TEST_TMPDIR/builds2")" -eq 1 ]
}

@test "pkg_map_bytes: a new source key drops the old key's cache" {
  STATE_DIR="$BATS_TEST_TMPDIR/state3"; LOG_DIR="$BATS_TEST_TMPDIR"; FUZZ_PREBUILT=0
  mkdir -p "$STATE_DIR/mapsize/oldkey"; echo 1 > "$STATE_DIR/mapsize/oldkey/p"
  prebuilt_key() { echo newkey; }
  go() { case "$1 $2" in "test -c") : > "${@: -2:1}" ;; "tool nm") _fake_nm ;; esac; }
  run pkg_map_bytes p
  [ ! -d "$STATE_DIR/mapsize/oldkey" ]
  [ -f "$STATE_DIR/mapsize/newkey/p" ]
}

@test "run_slice (go test path): passes -fuzzminimizetime only when a cap is given" {
  FUZZ_PREBUILT=0 PARALLEL=2
  go() { echo "go $*"; }
  run run_slice example.com/m/internal/core FuzzX 15m 100x
  [[ "$output" == *" -fuzzminimizetime=100x"* ]] || false
  run run_slice example.com/m/internal/csvsafe FuzzY 15m ""
  [[ "$output" != *"minimizetime"* ]] || false
}

@test "run_slice (prebuilt path): passes -test.fuzzminimizetime to the binary" {
  FUZZ_PREBUILT=1 PARALLEL=2 PREBUILT_DIR="$BATS_TEST_TMPDIR/pb2"; PREBUILT_ACTIVE_SHA=s1
  mkdir -p "$PREBUILT_DIR/s1" "$BATS_TEST_TMPDIR/src"
  printf 'example.com/m/internal/core\tcore\t%s\n' "$BATS_TEST_TMPDIR/src" > "$PREBUILT_DIR/s1/manifest.tsv"
  printf '#!/bin/sh\necho "bin $*"\n' > "$PREBUILT_DIR/s1/core.test"; chmod +x "$PREBUILT_DIR/s1/core.test"
  go() { [ "$1" = env ] && echo "$BATS_TEST_TMPDIR/gocache"; }
  run run_slice example.com/m/internal/core FuzzX 15m 100x
  [[ "$output" == *" -test.fuzzminimizetime=100x"* ]] || false
  run run_slice example.com/m/internal/core FuzzX 15m ""
  [[ "$output" != *"minimizetime"* ]] || false
}

# --- target_tags / FUZZ_TAGS_<fn>: per-target build tags, never global ----------------------

@test "target_tags reads FUZZ_TAGS_<fn> for that target only" {
  FUZZ_TAGS_FuzzA="keyorix_fuzz_fastkdf"
  run target_tags FuzzA
  [ "$output" = "keyorix_fuzz_fastkdf" ]
  run target_tags FuzzB
  [ -z "$output" ]
}

@test "target_tags ignores a value with anything but [A-Za-z0-9_,.]" {
  FUZZ_TAGS_FuzzA='x; rm -rf /'
  run target_tags FuzzA
  [ -z "$output" ]
  FUZZ_TAGS_FuzzA='a -ldflags=-X'
  run target_tags FuzzA
  [ -z "$output" ]
}

@test "run_slice (go test path): passes -tags only to a target that has FUZZ_TAGS" {
  FUZZ_PREBUILT=0 PARALLEL=2
  FUZZ_TAGS_FuzzX="keyorix_fuzz_fastkdf"
  go() { echo "go $*"; }
  run run_slice example.com/m/internal/core FuzzX 15m ""
  [[ "$output" == "go test -tags keyorix_fuzz_fastkdf "* ]] || false
  run run_slice example.com/m/internal/core FuzzY 15m ""
  [[ "$output" != *"-tags"* ]] || false
}

@test "run_slice (prebuilt path): a tagged target execs the tagged binary, others the plain one" {
  FUZZ_PREBUILT=1 PARALLEL=2 PREBUILT_DIR="$BATS_TEST_TMPDIR/pb3"; PREBUILT_ACTIVE_SHA=s1
  FUZZ_TAGS_FuzzX="keyorix_fuzz_fastkdf"
  mkdir -p "$PREBUILT_DIR/s1" "$BATS_TEST_TMPDIR/src"
  printf 'example.com/m/internal/core\tcore\t%s\n' "$BATS_TEST_TMPDIR/src" > "$PREBUILT_DIR/s1/manifest.tsv"
  printf '#!/bin/sh\necho plain\n' > "$PREBUILT_DIR/s1/core.test"
  printf '#!/bin/sh\necho tagged\n' > "$PREBUILT_DIR/s1/core.tag_keyorix_fuzz_fastkdf.test"
  chmod +x "$PREBUILT_DIR/s1/core.test" "$PREBUILT_DIR/s1/core.tag_keyorix_fuzz_fastkdf.test"
  go() { [ "$1" = env ] && echo "$BATS_TEST_TMPDIR/gocache"; }
  run run_slice example.com/m/internal/core FuzzX 15m ""
  [ "$output" = "tagged" ]
  run run_slice example.com/m/internal/core FuzzY 15m ""
  [ "$output" = "plain" ]
}

@test "run_slice (prebuilt path): a missing tagged binary falls back to the plain one" {
  FUZZ_PREBUILT=1 PARALLEL=2 PREBUILT_DIR="$BATS_TEST_TMPDIR/pb4"; PREBUILT_ACTIVE_SHA=s1
  FUZZ_TAGS_FuzzX="keyorix_fuzz_fastkdf"
  mkdir -p "$PREBUILT_DIR/s1" "$BATS_TEST_TMPDIR/src"
  printf 'example.com/m/internal/core\tcore\t%s\n' "$BATS_TEST_TMPDIR/src" > "$PREBUILT_DIR/s1/manifest.tsv"
  printf '#!/bin/sh\necho plain\n' > "$PREBUILT_DIR/s1/core.test"; chmod +x "$PREBUILT_DIR/s1/core.test"
  go() { [ "$1" = env ] && echo "$BATS_TEST_TMPDIR/gocache"; }
  run run_slice example.com/m/internal/core FuzzX 15m ""
  [ "$output" = "plain" ]
}

@test "reproducer_reverifies replays a tagged target with its tags" {
  LOG_DIR="$BATS_TEST_TMPDIR/logs"; mkdir -p "$LOG_DIR"
  FUZZ_TAGS_FuzzX="keyorix_fuzz_fastkdf"
  go() { echo "go $*" >> "$BATS_TEST_TMPDIR/calls"; return 1; }
  run reproducer_reverifies FuzzX example.com/m/internal/core
  [ "$status" -eq 0 ]
  grep -qF -- "go test -tags keyorix_fuzz_fastkdf example.com/m/internal/core -run=^FuzzX" "$BATS_TEST_TMPDIR/calls"
}

# --- taintoverlay targets: overlay flags, generation, discovery ------------------------------

@test "run_slice: a taintoverlay target gets -overlay and -vet=off, other tagged targets do not" {
  FUZZ_PREBUILT=0 PARALLEL=2 TAINT_OVERLAY_JSON=/o/overlay.json
  FUZZ_TAGS_FuzzTaintX="taintoverlay"
  FUZZ_TAGS_FuzzK="keyorix_fuzz_fastkdf"
  go() { echo "go $*"; }
  run run_slice example.com/m/internal/core FuzzTaintX 15m ""
  [[ "$output" == "go test -tags taintoverlay -overlay /o/overlay.json -vet=off "* ]] || false
  run run_slice example.com/m/internal/core FuzzK 15m ""
  [[ "$output" != *"-overlay"* ]] || false
}

@test "run_slice: without an overlay a taintoverlay target gets only -tags" {
  FUZZ_PREBUILT=0 PARALLEL=2 TAINT_OVERLAY_JSON=""
  FUZZ_TAGS_FuzzTaintX="taintoverlay"
  go() { echo "go $*"; }
  run run_slice example.com/m/internal/core FuzzTaintX 15m ""
  [[ "$output" == "go test -tags taintoverlay "* ]] || false
  [[ "$output" != *"-overlay"* ]] || false
}

@test "reproducer_reverifies replays a taintoverlay target with the overlay" {
  LOG_DIR="$BATS_TEST_TMPDIR/logs"; mkdir -p "$LOG_DIR"
  TAINT_OVERLAY_JSON=/o/overlay.json FUZZ_TAGS_FuzzTaintX="taintoverlay"
  go() { echo "go $*" >> "$BATS_TEST_TMPDIR/calls"; return 1; }
  run reproducer_reverifies FuzzTaintX example.com/m/internal/core
  grep -qF -- "go test -tags taintoverlay -overlay /o/overlay.json -vet=off example.com/m/internal/core -run=^FuzzTaintX" "$BATS_TEST_TMPDIR/calls"
}

@test "ensure_taint_overlay: generates once per toolchain, reuses the cache, disables on failure" {
  STATE_DIR="$BATS_TEST_TMPDIR/st"; LOG_DIR="$BATS_TEST_TMPDIR/lg"; mkdir -p "$STATE_DIR" "$LOG_DIR"
  mkdir -p "$BATS_TEST_TMPDIR/gen"; echo 'package main' > "$BATS_TEST_TMPDIR/gen/main.go"
  TAINT_OVERLAY_GEN="$BATS_TEST_TMPDIR/gen" TAINT_OVERLAY_JSON=""
  go() {
    case "$1" in
      env) [ "$2" = GOVERSION ] && echo go9.9.9 || echo /goroot ;;
      run) echo run >> "$BATS_TEST_TMPDIR/gen-calls"; mkdir -p "$4" && echo '{}' > "$4/overlay.json" ;;
    esac
  }
  ensure_taint_overlay
  [[ "$TAINT_OVERLAY_JSON" == "$STATE_DIR/taintoverlay/go9.9.9-"*"/overlay.json" ]] || false
  TAINT_OVERLAY_JSON=""; ensure_taint_overlay
  [ "$(wc -l < "$BATS_TEST_TMPDIR/gen-calls")" -eq 1 ]
  # generator failure: no overlay, no half-written cache dir, a log line
  rm -rf "$STATE_DIR/taintoverlay"; TAINT_OVERLAY_JSON=""
  go() { case "$1" in env) echo x ;; run) mkdir -p "$4"; return 1 ;; esac; }
  ensure_taint_overlay
  [ -z "$TAINT_OVERLAY_JSON" ]
  [ ! -d "$STATE_DIR/taintoverlay/x-$(printf '%s\n' x | sha256sum | cut -c1-8)" ]
}

@test "discover lists a taintoverlay-only target through the overlay, once" {
  MODULE_DIR="$BATS_TEST_TMPDIR/mod"; mkdir -p "$MODULE_DIR/internal/core"; LOG_DIR="$BATS_TEST_TMPDIR/lg"; mkdir -p "$LOG_DIR"
  printf '//go:build taintoverlay\n\npackage core\n' > "$MODULE_DIR/internal/core/taint_fuzz_test.go"
  TAINT_OVERLAY_JSON=/o/overlay.json TAINT_DIRS=""; EXTRA_MODULES=""
  go() {
    case "$1" in
      list) if [ "$2" = "-f" ]; then echo "$MODULE_DIR/internal/core"; else echo example.com/m/internal/core; fi ;;
      test) case " $* " in *" -overlay "*) printf 'FuzzPlain\nFuzzTaintA\n' ;; *) printf 'FuzzPlain\n' ;; esac ;;
    esac
  }
  run discover
  [ "$output" = "$(printf 'example.com/m/internal/core|FuzzPlain\nexample.com/m/internal/core|FuzzTaintA')" ]
}

# --- env_slug -----------------------------------------------------------------

@test "env_slug: dots and slashes become underscores (valid bash identifier)" {
  run env_slug example.com/m/internal/core
  [ "$output" = "example_com_m_internal_core" ]
}

@test "env_slug: a github.com-style import path is a valid identifier" {
  run env_slug github.com/keyorixhq/keyorix/server/http
  [ "$output" = "github_com_keyorixhq_keyorix_server_http" ]
  [[ "$output" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || false
}

# --- minimize_cap_for: per-package MINIMIZE_TIME_<slug> override -------------

@test "minimize_cap_for: per-package override wins over the computed default" {
  pkg_map_bytes() { echo 479378; }
  MINIMIZE_CAP=on MINIMIZE_CAP_VALUE=100x MINIMIZE_TIME_example_com_m_internal_core=10x \
    run minimize_cap_for example.com/m/internal/core
  [ "$output" = "10x" ]
}

@test "minimize_cap_for: per-package override of 0 is honored, not treated as unset" {
  pkg_map_bytes() { echo 479378; }
  MINIMIZE_CAP=on MINIMIZE_TIME_example_com_m_internal_core=0 \
    run minimize_cap_for example.com/m/internal/core
  [ "$output" = "0" ]
}

@test "minimize_cap_for: override only applies to its own package" {
  pkg_map_bytes() { echo 5461; }   # under threshold -- would normally be no-flag
  MINIMIZE_CAP=on MINIMIZE_TIME_example_com_m_internal_core=10x \
    run minimize_cap_for example.com/m/internal/OTHERPKG
  [ -z "$output" ]
}

@test "minimize_cap_for: no override -> falls back to computed default as before" {
  pkg_map_bytes() { echo 479378; }
  MINIMIZE_CAP=on MINIMIZE_CAP_VALUE=100x run minimize_cap_for example.com/m/internal/core
  [ "$output" = "100x" ]
}

@test "minimize_cap_for: override is still gated on MINIMIZE_CAP=on" {
  pkg_map_bytes() { echo 479378; }
  MINIMIZE_CAP=off MINIMIZE_TIME_example_com_m_internal_core=10x \
    run minimize_cap_for example.com/m/internal/core
  [ -z "$output" ]
}

# --- is_slow_target -----------------------------------------------------------

@test "is_slow_target: rate below threshold -> slow" {
  measured_exec_rate() { echo 5; }
  CONCURRENT_SLOW_THRESHOLD=20 run is_slow_target FuzzX
  [ "$status" -eq 0 ]
}

@test "is_slow_target: rate at or above threshold -> not slow" {
  measured_exec_rate() { echo 20; }
  CONCURRENT_SLOW_THRESHOLD=20 run is_slow_target FuzzX
  [ "$status" -ne 0 ]
}

@test "is_slow_target: unmeasured (0) rate -> not slow (unknown is not confirmed-slow)" {
  measured_exec_rate() { echo 0; }
  CONCURRENT_SLOW_THRESHOLD=20 run is_slow_target FuzzX
  [ "$status" -ne 0 ]
}

# --- pick_group_size -----------------------------------------------------------

@test "pick_group_size: CONCURRENT_TARGETS off -> always 1" {
  TARGETS=("pkg1|FuzzA" "pkg2|FuzzB" "pkg3|FuzzC")
  is_slow_target() { return 0; }   # even if everything is "slow"
  CONCURRENT_TARGETS=off run pick_group_size 0
  [ "$output" = 1 ]
}

@test "pick_group_size: selected target itself not slow -> 1" {
  TARGETS=("pkg1|FuzzA" "pkg2|FuzzB")
  is_slow_target() { return 1; }
  CONCURRENT_TARGETS=on run pick_group_size 0
  [ "$output" = 1 ]
}

@test "pick_group_size: contiguous run of slow targets groups up to the cap" {
  TARGETS=("pkg1|FuzzA" "pkg2|FuzzB" "pkg3|FuzzC" "pkg4|FuzzD")
  is_slow_target() { return 0; }   # everything slow
  CONCURRENT_TARGETS=on CONCURRENT_MAX_TARGETS=3 run pick_group_size 0
  [ "$output" = 3 ]
}

@test "pick_group_size: stops at the first non-slow follower (contiguous-only)" {
  TARGETS=("pkg1|FuzzA" "pkg2|FuzzB" "pkg3|FuzzC" "pkg4|FuzzD")
  is_slow_target() { [ "$1" != FuzzC ]; }   # FuzzC (index 2) is fast
  CONCURRENT_TARGETS=on CONCURRENT_MAX_TARGETS=3 run pick_group_size 0
  [ "$output" = 2 ]
}

@test "pick_group_size: never exceeds the end of TARGETS (no wrap)" {
  TARGETS=("pkg1|FuzzA" "pkg2|FuzzB" "pkg3|FuzzC")
  is_slow_target() { return 0; }
  CONCURRENT_TARGETS=on CONCURRENT_MAX_TARGETS=5 run pick_group_size 1   # only 2 entries remain (i=1,2)
  [ "$output" = 2 ]
}

@test "pick_group_size: CONCURRENT_MAX_TARGETS floors at 2" {
  TARGETS=("pkg1|FuzzA" "pkg2|FuzzB" "pkg3|FuzzC")
  is_slow_target() { return 0; }
  CONCURRENT_TARGETS=on CONCURRENT_MAX_TARGETS=1 run pick_group_size 0
  [ "$output" = 2 ]
}

@test "pick_group_size: last target in TARGETS with nothing after it -> 1" {
  TARGETS=("pkg1|FuzzA" "pkg2|FuzzB" "pkg3|FuzzC")
  is_slow_target() { return 0; }
  CONCURRENT_TARGETS=on CONCURRENT_MAX_TARGETS=3 run pick_group_size 2
  [ "$output" = 1 ]
}

# --- run_target_group -----------------------------------------------------------
# run_slice, reproducer_reverifies, handle_crash, record_saturation and
# quarantine_unverified are all stubbed: these tests pin run_target_group's OWN
# orchestration (which functions get called, how many times, with which
# arguments derived from which group member) — not go test or the real crash
# pipeline, exactly like the minimize-cap tests above pin the runner's
# decisions rather than Go itself.

@test "run_target_group: size 1 behaves exactly like the pre-concurrent single path" {
  TARGETS=("pkgA|FuzzA")
  LOG_DIR="$BATS_TEST_TMPDIR"; FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  resolve_duration() { echo 15m; }
  MINIMIZE_CAP=off
  run_slice() { echo "ran $1 $2 $3 $4" >> "$BATS_TEST_TMPDIR/calls"; return 0; }
  record_saturation() { echo "sat $1" >> "$BATS_TEST_TMPDIR/calls"; }
  run run_target_group 0 1
  [ "$status" -eq 0 ]
  grep -q '^ran pkgA FuzzA 15m $' "$BATS_TEST_TMPDIR/calls"
  grep -q '^sat FuzzA$' "$BATS_TEST_TMPDIR/calls"
}

@test "run_target_group: size 2 runs both members and records saturation for both" {
  TARGETS=("pkgA|FuzzA" "pkgB|FuzzB")
  LOG_DIR="$BATS_TEST_TMPDIR"; FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  resolve_duration() { echo 15m; }
  MINIMIZE_CAP=off
  run_slice() { echo "ran $2" >> "$BATS_TEST_TMPDIR/calls"; return 0; }
  record_saturation() { echo "sat $1" >> "$BATS_TEST_TMPDIR/calls"; }
  run run_target_group 0 2
  [ "$status" -eq 0 ]
  grep -q '^ran FuzzA$' "$BATS_TEST_TMPDIR/calls"
  grep -q '^ran FuzzB$' "$BATS_TEST_TMPDIR/calls"
  grep -q '^sat FuzzA$' "$BATS_TEST_TMPDIR/calls"
  grep -q '^sat FuzzB$' "$BATS_TEST_TMPDIR/calls"
}

@test "run_target_group: a reproducer dir for one member triggers handle_crash for THAT member only" {
  TARGETS=("pkgA|FuzzA" "pkgB|FuzzB")
  LOG_DIR="$BATS_TEST_TMPDIR"; FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  resolve_duration() { echo 15m; }
  MINIMIZE_CAP=off REVERIFY_CRASH=off
  mkdir -p "$BATS_TEST_TMPDIR/sub/testdata/fuzz/FuzzA"
  cd "$BATS_TEST_TMPDIR/sub"
  run_slice() { echo x > "$BATS_TEST_TMPDIR/sub/testdata/fuzz/FuzzA/repro1"; return 1; }   # the slice writes the crasher
  handle_crash() { echo "crash $1 $2 $3" >> "$BATS_TEST_TMPDIR/calls"; }
  record_saturation() { :; }
  run run_target_group 0 2
  [ "$status" -eq 0 ]
  grep -q '^crash FuzzA pkgA 1$' "$BATS_TEST_TMPDIR/calls"
  ! grep -q 'crash FuzzB' "$BATS_TEST_TMPDIR/calls"
}

@test "run_target_group: unverified reproducer quarantines instead of alerting" {
  TARGETS=("pkgA|FuzzA")
  LOG_DIR="$BATS_TEST_TMPDIR"; FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  resolve_duration() { echo 15m; }
  MINIMIZE_CAP=off REVERIFY_CRASH=on
  mkdir -p "$BATS_TEST_TMPDIR/sub2/testdata/fuzz/FuzzA"
  cd "$BATS_TEST_TMPDIR/sub2"
  run_slice() { echo x > "$BATS_TEST_TMPDIR/sub2/testdata/fuzz/FuzzA/repro1"; return 1; }
  reproducer_reverifies() { return 1; }   # transient
  handle_crash() { echo "SHOULD NOT BE CALLED" >> "$BATS_TEST_TMPDIR/calls"; }
  quarantine_unverified() { echo "quarantined $1" >> "$BATS_TEST_TMPDIR/calls"; }
  record_saturation() { :; }
  run run_target_group 0 1
  [ "$status" -eq 0 ]
  grep -q '^quarantined FuzzA$' "$BATS_TEST_TMPDIR/calls"
  ! grep -q 'SHOULD NOT' "$BATS_TEST_TMPDIR/calls"
}

@test "run_target_group: a failing slice that wrote no file is NOT a crash, whatever seeds are checked in (fuzz-corpus#171)" {
  TARGETS=("pkgA|FuzzA")
  LOG_DIR="$BATS_TEST_TMPDIR"; FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  resolve_duration() { echo 15m; }
  MINIMIZE_CAP=off REVERIFY_CRASH=on
  mkdir -p "$BATS_TEST_TMPDIR/sub3/testdata/fuzz/FuzzA"
  echo seed > "$BATS_TEST_TMPDIR/sub3/testdata/fuzz/FuzzA/seed1"
  cd "$BATS_TEST_TMPDIR/sub3"
  run_slice() { echo "--- FAIL: FuzzA (4605.15s)" ; echo "    fuzzing process terminated without fuzzing: EOF"; return 1; }
  reproducer_reverifies() { echo "reverify" >> "$BATS_TEST_TMPDIR/calls"; return 0; }
  handle_crash() { echo "handle_crash" >> "$BATS_TEST_TMPDIR/calls"; }
  quarantine_unverified() { echo "quarantine" >> "$BATS_TEST_TMPDIR/calls"; }
  report_nonrepro_exit() { echo "nonrepro $1 $2" >> "$BATS_TEST_TMPDIR/calls"; }
  record_saturation() { :; }
  run run_target_group 0 1
  [ "$status" -eq 0 ]
  grep -q '^nonrepro FuzzA 1$' "$BATS_TEST_TMPDIR/calls"
  ! grep -qE 'handle_crash|quarantine|reverify' "$BATS_TEST_TMPDIR/calls"
}

@test "run_target_group: a seed-only dir and a clean exit does nothing" {
  TARGETS=("pkgA|FuzzA")
  LOG_DIR="$BATS_TEST_TMPDIR"; FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  resolve_duration() { echo 15m; }
  MINIMIZE_CAP=off REVERIFY_CRASH=on
  mkdir -p "$BATS_TEST_TMPDIR/sub4/testdata/fuzz/FuzzA"
  echo seed > "$BATS_TEST_TMPDIR/sub4/testdata/fuzz/FuzzA/seed1"
  cd "$BATS_TEST_TMPDIR/sub4"
  run_slice() { return 0; }
  reproducer_reverifies() { echo "reverify" >> "$BATS_TEST_TMPDIR/calls"; return 0; }
  handle_crash() { echo "handle_crash" >> "$BATS_TEST_TMPDIR/calls"; }
  quarantine_unverified() { echo "quarantine" >> "$BATS_TEST_TMPDIR/calls"; }
  record_saturation() { :; }
  run run_target_group 0 1
  [ "$status" -eq 0 ]
  [ ! -s "$BATS_TEST_TMPDIR/calls" ] || false
}

# --- recurring "transient" failures --------------------------------------------
# A reproducer that replays clean is quarantined as transient; the SAME failure class coming
# back is not noise and must be alerted (2026-11-30, FuzzMongoReply x3 in 9 days).

@test "slice_failure_signature: file + first two message words, no numbers" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  printf 'old line\n' >"$LOG_DIR/FuzzA.log"
  off="$(wc -c <"$LOG_DIR/FuzzA.log")"
  cat >>"$LOG_DIR/FuzzA.log" <<'EOF'
--- FAIL: FuzzA (0.71s)
    --- FAIL: FuzzA/abc (0.71s)
        budget.go:318: RESGUARD mongo_reply: input=7 bytes elapsed=701ms over budget
EOF
  run slice_failure_signature FuzzA "$off"
  [ "$status" -eq 0 ]
  [ "$output" = "budget.go RESGUARD mongo_reply:" ]
}

@test "slice_failure_signature: only this slice's output counts and a bare worker death has no class" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  printf '        old_test.go:9: earlier failure\n' >"$LOG_DIR/FuzzA.log"
  off="$(wc -c <"$LOG_DIR/FuzzA.log")"
  printf 'fuzzing process hung or terminated unexpectedly: exit status 2\n' >>"$LOG_DIR/FuzzA.log"
  run slice_failure_signature FuzzA "$off"
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "unverified_recurrence: counts only quarantined findings with the exact signature" {
  FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  mkdir -p "$FINDINGS_DIR/FuzzA/unverified-1" "$FINDINGS_DIR/FuzzA/unverified-2" "$FINDINGS_DIR/FuzzA/unverified-3" "$FINDINGS_DIR/FuzzA/unverified-4"
  echo "budget.go RESGUARD mongo_reply:" >"$FINDINGS_DIR/FuzzA/unverified-1/signature.txt"
  echo "budget.go RESGUARD mongo_reply:" >"$FINDINGS_DIR/FuzzA/unverified-2/signature.txt"
  echo "other_test.go boom x" >"$FINDINGS_DIR/FuzzA/unverified-3/signature.txt"
  # unverified-4: a legacy dir without signature.txt
  run unverified_recurrence FuzzA "budget.go RESGUARD mongo_reply:"
  [ "$output" = "2" ]
  run unverified_recurrence FuzzA ""
  [ "$output" = "0" ]
}

@test "report_recurring_unverified: silent on the first occurrence, alerts on the second, once per day" {
  FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"; STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$STATE_DIR"
  sig="budget.go RESGUARD mongo_reply:"
  mkdir -p "$FINDINGS_DIR/FuzzA/unverified-1"; echo "$sig" >"$FINDINGS_DIR/FuzzA/unverified-1/signature.txt"
  notify_alert() { echo "alert $2" >> "$BATS_TEST_TMPDIR/alerts"; }
  notify() { echo "plain" >> "$BATS_TEST_TMPDIR/alerts"; }
  KNOWN_FIXED_FILE="$BATS_TEST_TMPDIR/no-such-file"
  log() { :; }
  report_recurring_unverified FuzzA "$sig"
  [ ! -e "$BATS_TEST_TMPDIR/alerts" ]
  mkdir -p "$FINDINGS_DIR/FuzzA/unverified-2"; echo "$sig" >"$FINDINGS_DIR/FuzzA/unverified-2/signature.txt"
  report_recurring_unverified FuzzA "$sig"
  [ "$(wc -l <"$BATS_TEST_TMPDIR/alerts")" -eq 1 ]
  report_recurring_unverified FuzzA "$sig"     # same day, same signature: no second page
  [ "$(wc -l <"$BATS_TEST_TMPDIR/alerts")" -eq 1 ]
}

@test "report_recurring_unverified: no signature, no alert" {
  FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"; STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$STATE_DIR"
  notify_alert() { echo "alert" >> "$BATS_TEST_TMPDIR/alerts"; }
  log() { :; }
  report_recurring_unverified FuzzA ""
  [ ! -e "$BATS_TEST_TMPDIR/alerts" ]
}

@test "quarantine_unverified: stores the signature next to the reproducer" {
  FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  _new_repro_dir() { mkdir -p "$BATS_TEST_TMPDIR/stage"; echo x >"$BATS_TEST_TMPDIR/stage/repro1"; echo "$BATS_TEST_TMPDIR/stage"; }
  quarantine_unverified FuzzA "budget.go RESGUARD mongo_reply:"
  f="$(ls "$FINDINGS_DIR"/FuzzA/unverified-*/signature.txt)"
  [ "$(cat "$f")" = "budget.go RESGUARD mongo_reply:" ]
}

@test "run_target_group: an unverified reproducer passes its failure signature on and checks for recurrence" {
  TARGETS=("pkgA|FuzzA")
  LOG_DIR="$BATS_TEST_TMPDIR"; FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  resolve_duration() { echo 15m; }
  MINIMIZE_CAP=off REVERIFY_CRASH=on
  mkdir -p "$BATS_TEST_TMPDIR/sub5/testdata/fuzz/FuzzA"
  cd "$BATS_TEST_TMPDIR/sub5"
  run_slice() {
    echo x > "$BATS_TEST_TMPDIR/sub5/testdata/fuzz/FuzzA/repro1"
    echo "        budget.go:318: RESGUARD mongo_reply: input=7 bytes"
    return 1
  }
  reproducer_reverifies() { return 1; }
  handle_crash() { echo "SHOULD NOT BE CALLED" >> "$BATS_TEST_TMPDIR/calls"; }
  quarantine_unverified() { echo "quarantined $1 [$2]" >> "$BATS_TEST_TMPDIR/calls"; }
  report_recurring_unverified() { echo "recurring $1 [$2]" >> "$BATS_TEST_TMPDIR/calls"; }
  record_saturation() { :; }
  run run_target_group 0 1
  [ "$status" -eq 0 ]
  grep -q '^quarantined FuzzA \[budget.go RESGUARD mongo_reply:\]$' "$BATS_TEST_TMPDIR/calls"
  grep -q '^recurring FuzzA \[budget.go RESGUARD mongo_reply:\]$' "$BATS_TEST_TMPDIR/calls"
  ! grep -q 'SHOULD NOT' "$BATS_TEST_TMPDIR/calls"
}

# --- stall_summary -----------------------------------------------------------

@test "stall_summary is silent when the slice saw no freezes" {
  LOG_DIR="$BATS_TEST_TMPDIR"; mkdir -p "$LOG_DIR/stalls"; : >"$LOG_DIR/stalls/FuzzA.stalls"
  run stall_summary FuzzA
  [ "$status" -eq 0 ]
  [ ! -e "$LOG_DIR/stalls.tsv" ]
}

@test "stall_summary reports count, max and total across go duration formats" {
  LOG_DIR="$BATS_TEST_TMPDIR"; mkdir -p "$LOG_DIR/stalls"
  cat >"$LOG_DIR/stalls/FuzzA.stalls" <<'EOF'
2026-11-18T00:00:01Z pid=1 exe=a.test frozen=700ms
2026-11-18T00:00:09Z pid=1 exe=a.test frozen=12.5s
2026-11-18T00:01:09Z pid=2 exe=a.test frozen=1m2s
EOF
  run stall_summary FuzzA
  [ "$status" -eq 0 ]
  [[ "$output" == *"stalls: FuzzA 3 62.0 75.2"* ]]
  run cut -f2-5 "$LOG_DIR/stalls.tsv"
  [ "$output" = "$(printf 'FuzzA\t3\t62.0\t75.2')" ]
}

# --- EXTRA_MODULES (nested modules in the rotation) ---------------------------

# Root module with one Fuzz target plus a nested module (own go.mod, not in any
# go.work) with another; stdlib only, so no network.
_extra_fixture() {
  FIX="$BATS_TEST_TMPDIR/mod"; mkdir -p "$FIX/rootpkg" "$FIX/sub/subpkg" "$BATS_TEST_TMPDIR/state"
  printf 'module example.com/mod\n\ngo 1.22\n' >"$FIX/go.mod"
  printf 'module example.com/mod/sub\n\ngo 1.22\n' >"$FIX/sub/go.mod"
  printf 'package rootpkg\n\nimport "testing"\n\nfunc FuzzRoot(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) {}) }\n' >"$FIX/rootpkg/r_test.go"
  printf 'package subpkg\n\nimport "testing"\n\nfunc FuzzSub(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) {}) }\n' >"$FIX/sub/subpkg/s_test.go"
  MODULE_DIR="$FIX"; STATE_DIR="$BATS_TEST_TMPDIR/state"
  unset GOWORK
}

@test "discover without EXTRA_MODULES does not see a nested module's targets" {
  _extra_fixture
  EXTRA_MODULES=""
  cd "$FIX"
  run discover
  [[ "$output" == *"example.com/mod/rootpkg|FuzzRoot"* ]]
  [[ "$output" != *"FuzzSub"* ]]
}

@test "discover with EXTRA_MODULES includes the nested module's targets" {
  _extra_fixture
  EXTRA_MODULES="sub"
  setup_extra_modules
  cd "$FIX"
  run discover
  [[ "$output" == *"example.com/mod/rootpkg|FuzzRoot"* ]]
  [[ "$output" == *"example.com/mod/sub/subpkg|FuzzSub"* ]]
}

@test "discover logs a package whose tests do not build instead of dropping its targets silently" {
  _extra_fixture
  mkdir -p "$FIX/brokenpkg"
  printf 'package brokenpkg\n\nimport "testing"\n\nfunc FuzzBroken(f *testing.F) { undefinedSymbol() }\n' >"$FIX/brokenpkg/b_test.go"
  LOG_DIR="$BATS_TEST_TMPDIR/logs"; mkdir -p "$LOG_DIR"
  EXTRA_MODULES=""
  cd "$FIX"
  run discover
  [[ "$output" == *"example.com/mod/rootpkg|FuzzRoot"* ]]
  [[ "$output" != *"|FuzzBroken"* ]]
  grep -q "discover: WARNING — cannot list fuzz targets in example.com/mod/brokenpkg" "$LOG_DIR/rotation.log"
}

@test "setup_extra_modules writes the workspace outside the checkout and skips a dir with no go.mod" {
  _extra_fixture
  EXTRA_MODULES="sub nonexistent"
  run setup_extra_modules
  [ "$status" -eq 0 ]
  setup_extra_modules 2>/dev/null
  [ "$GOWORK" = "$STATE_DIR/extra-modules.go.work" ]
  grep -q "$FIX/sub" "$GOWORK"
  ! grep -q nonexistent "$GOWORK"
}

# --- new_repro_files: checked-in seeds are not a reproducer (fuzz-corpus#171) ---

@test "new_repro_files: a slice that wrote nothing yields no reproducer even with a seed corpus" {
  LOG_DIR="$BATS_TEST_TMPDIR/logs"; mkdir -p "$LOG_DIR"
  mod="$BATS_TEST_TMPDIR/mod"; mkdir -p "$mod/testdata/fuzz/FuzzZ"
  echo a > "$mod/testdata/fuzz/FuzzZ/seed1"; echo b > "$mod/testdata/fuzz/FuzzZ/seed2"
  cd "$mod"
  snapshot_repro_files FuzzZ
  run new_repro_files FuzzZ
  [ "$status" -eq 0 ]
  [ -z "$output" ]
}

@test "new_repro_files: only a file written during the slice is reported" {
  LOG_DIR="$BATS_TEST_TMPDIR/logs"; mkdir -p "$LOG_DIR"
  mod="$BATS_TEST_TMPDIR/mod"; mkdir -p "$mod/testdata/fuzz/FuzzZ"
  echo a > "$mod/testdata/fuzz/FuzzZ/seed1"
  cd "$mod"
  snapshot_repro_files FuzzZ
  echo crash > "$mod/testdata/fuzz/FuzzZ/deadbeef"
  run new_repro_files FuzzZ
  [ "$output" = "$mod/testdata/fuzz/FuzzZ/deadbeef" ]
}

@test "new_repro_files: no snapshot means every file counts (never suppresses a crash)" {
  LOG_DIR="$BATS_TEST_TMPDIR/logs"; mkdir -p "$LOG_DIR"
  mod="$BATS_TEST_TMPDIR/mod"; mkdir -p "$mod/testdata/fuzz/FuzzZ"
  echo a > "$mod/testdata/fuzz/FuzzZ/seed1"
  cd "$mod"
  run new_repro_files FuzzZ
  [ "$output" = "$mod/testdata/fuzz/FuzzZ/seed1" ]
}

@test "new_repro_files: a target whose testdata dir appears during the slice reports its files" {
  LOG_DIR="$BATS_TEST_TMPDIR/logs"; mkdir -p "$LOG_DIR"
  mod="$BATS_TEST_TMPDIR/mod"; mkdir -p "$mod"
  cd "$mod"
  snapshot_repro_files FuzzZ
  mkdir -p testdata/fuzz/FuzzZ; echo crash > testdata/fuzz/FuzzZ/c1
  run new_repro_files FuzzZ
  [ "$output" = "$mod/testdata/fuzz/FuzzZ/c1" ]
}

@test "_new_repro_dir stages only the new files, and nothing when there are none" {
  LOG_DIR="$BATS_TEST_TMPDIR/logs"; mkdir -p "$LOG_DIR"
  mod="$BATS_TEST_TMPDIR/mod"; mkdir -p "$mod/testdata/fuzz/FuzzZ"
  echo a > "$mod/testdata/fuzz/FuzzZ/seed1"
  cd "$mod"
  snapshot_repro_files FuzzZ
  run _new_repro_dir FuzzZ
  [ -z "$output" ]
  echo crash > "$mod/testdata/fuzz/FuzzZ/deadbeef"
  run _new_repro_dir FuzzZ
  [[ "$output" == /* ]] || false
  [ -f "$output/deadbeef" ]
  [ ! -e "$output/seed1" ]
}

# --- notify / notify_crash / notify_alert: crashes must be distinguishable in ntfy ---------

_stub_curl() {
  CURL_ARGS_FILE="$BATS_TEST_TMPDIR/curl.args"
  : >"$CURL_ARGS_FILE"
  curl() { printf '%s\n' "$@" >"$CURL_ARGS_FILE"; }
  NOTIFY_URL=https://ntfy.invalid/topic
  LOG_DIR="$BATS_TEST_TMPDIR"
}

@test "notify_crash sends max priority, siren tags and a title that leads with the target" {
  _stub_curl
  notify_crash "boxA CRASH (issue) FuzzX in pkg/x" FuzzX
  run cat "$CURL_ARGS_FILE"
  [[ "$output" == *"Priority: 5"* ]]
  [[ "$output" == *"Tags: rotating_light,skull"* ]]
  [[ "$output" == *"Title: CRASH FuzzX on "* ]]
  [[ "$output" == *"boxA CRASH (issue) FuzzX in pkg/x"* ]]
}

@test "notify_alert is high priority with a warning tag, distinct from a crash" {
  _stub_curl
  notify_alert "HARNESS BROKEN: FuzzY" FuzzY
  run cat "$CURL_ARGS_FILE"
  [[ "$output" == *"Priority: 4"* ]]
  [[ "$output" == *"Tags: warning"* ]]
  [[ "$output" == *"Title: ALERT FuzzY on "* ]]
  [[ "$output" != *"skull"* ]]
}

@test "plain notify keeps the old shape: default title, no priority, no tags" {
  _stub_curl
  notify "hello"
  run cat "$CURL_ARGS_FILE"
  [[ "$output" == *"Title: fuzz-runner "* ]]
  [[ "$output" != *"Priority:"* ]]
  [[ "$output" != *"Tags:"* ]]
}

@test "NOTIFY_CRASH_PRIORITY overrides the crash priority" {
  _stub_curl
  NOTIFY_CRASH_PRIORITY=4
  notify_crash "x" FuzzZ
  run cat "$CURL_ARGS_FILE"
  [[ "$output" == *"Priority: 4"* ]]
}

@test "notify_crash with an empty body still sends a host-naming message" {
  _stub_curl
  notify_crash "   " FuzzE
  run cat "$CURL_ARGS_FILE"
  [[ "$output" == *"fuzz-runner tried to send an empty notification"* ]]
  [[ "$output" == *"Priority: 5"* ]]
}

@test "notify sends nothing when NOTIFY_URL is unset" {
  _stub_curl
  NOTIFY_URL=
  notify_crash "x" FuzzN
  [ -z "$(cat "$CURL_ARGS_FILE")" ]
}

# --- target_env / ENV_<fn>: per-target environment, never global ---------------------------

@test "target_env reads ENV_<fn> into TARGET_ENV and nothing else" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  ENV_FuzzA="KX_HOSTILE_ALLOW=O7 OTHER=1"
  target_env FuzzA
  [ "${#TARGET_ENV[@]}" -eq 2 ]
  [ "${TARGET_ENV[0]}" = "KX_HOSTILE_ALLOW=O7" ]
  [ "${TARGET_ENV[1]}" = "OTHER=1" ]
  target_env FuzzB
  [ "${#TARGET_ENV[@]}" -eq 0 ]
}

@test "target_env skips and logs malformed tokens instead of running them" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  ENV_FuzzM='GOOD=1 bad;rm 9X=1 =x'
  target_env FuzzM
  [ "${#TARGET_ENV[@]}" -eq 1 ]
  [ "${TARGET_ENV[0]}" = "GOOD=1" ]
  run grep -c "ignoring malformed token" "$LOG_DIR/rotation.log"
  [ "$output" = "3" ]
}

@test "run_slice applies the target's env to go test and no other target's" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  FUZZ_PREBUILT=0 PARALLEL=2
  ENV_FuzzAws="KX_HOSTILE_ALLOW=O7"
  go() { printf 'KX_HOSTILE_ALLOW=%s\n' "${KX_HOSTILE_ALLOW:-unset}" >"$BATS_TEST_TMPDIR/go.seen"; }
  run_slice example.com/p FuzzAws 1s ""
  run cat "$BATS_TEST_TMPDIR/go.seen"
  [ "$output" = "KX_HOSTILE_ALLOW=O7" ]
  run_slice example.com/p FuzzOther 1s ""
  run cat "$BATS_TEST_TMPDIR/go.seen"
  [ "$output" = "KX_HOSTILE_ALLOW=unset" ]
}

@test "reproducer_reverifies replays with the target's env" {
  LOG_DIR="$BATS_TEST_TMPDIR"
  ENV_FuzzAws="KX_HOSTILE_ALLOW=O7"
  go() { printf 'KX_HOSTILE_ALLOW=%s\n' "${KX_HOSTILE_ALLOW:-unset}" >"$BATS_TEST_TMPDIR/go.seen"; return 0; }
  run reproducer_reverifies FuzzAws example.com/p
  run cat "$BATS_TEST_TMPDIR/go.seen"
  [ "$output" = "KX_HOSTILE_ALLOW=O7" ]
}
