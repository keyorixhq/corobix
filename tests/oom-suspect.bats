#!/usr/bin/env bats
# OOM-EVENT-1: a chunk killed by the OOM killer is classified OOM-SUSPECT, logged and counted,
# while crash handling stays as it was. `go` is a stub (exit 137 / normal failure / clean), the
# real run_slice and run_target_group run; nothing touches the network or a real cgroup.

setup() {
  FUZZ_RUNNER_LIB=1 source "${BATS_TEST_DIRNAME}/../fuzz-runner.sh"
  LOG_DIR="$BATS_TEST_TMPDIR/logs"; STATE_DIR="$BATS_TEST_TMPDIR/state"
  FINDINGS_DIR="$BATS_TEST_TMPDIR/findings"
  mkdir -p "$LOG_DIR" "$STATE_DIR" "$BATS_TEST_TMPDIR/mod/testdata/fuzz/FuzzA"
  cd "$BATS_TEST_TMPDIR/mod"
  TARGETS=("pkgA|FuzzA")
  PARALLEL=1 MINIMIZE_CAP=off REVERIFY_CRASH=on
  unset FUZZ_CGROUP_EVENTS FUZZ_OOM_GOMEMLIMIT OOM_STATUS_LOG
  resolve_duration() { echo 15m; }
  record_saturation() { echo "sat $1" >> "$BATS_TEST_TMPDIR/calls"; }
  handle_crash() { echo "crash $1 $3" >> "$BATS_TEST_TMPDIR/calls"; }
  quarantine_unverified() { echo "quarantine $1" >> "$BATS_TEST_TMPDIR/calls"; }
  report_recurring_unverified() { :; }
  : > "$BATS_TEST_TMPDIR/calls"
}

@test "exit 137 with 'signal: killed' is OOM-SUSPECT: logged, status line, counter, not a clean run" {
  go() { echo "fuzz: elapsed: 3s, execs: 100"; echo "signal: killed"; return 137; }
  run_target_group 0 1 2>/dev/null || true
  grep -q 'OOM-SUSPECT FuzzA chunk=15m exit=137 evidence=exit137,signal-killed' "$LOG_DIR/rotation.log"
  [ "$(wc -l < "$LOG_DIR/oom-suspect.log")" -eq 1 ]
  IFS=$'\t' read -r ts fn dur rc ev < "$LOG_DIR/oom-suspect.log"
  [[ "$ts" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T ]]
  [ "$fn $dur $rc" = "FuzzA 15m 137" ]
  [ "$(cat "$STATE_DIR/oom/$(date -u +%F)")" = 1 ]
  ! grep -q '^sat ' "$BATS_TEST_TMPDIR/calls"
  ! grep -q '^crash ' "$BATS_TEST_TMPDIR/calls"
  [ "$CHUNK_OOM_SUSPECT" = 1 ]
}

@test "go test's own rc 1 plus 'signal: killed' in the output is OOM-SUSPECT too" {
  go() { echo "fuzzing process hung or terminated unexpectedly: signal: killed"; return 1; }
  run_target_group 0 1 2>/dev/null || true
  grep -q 'OOM-SUSPECT FuzzA chunk=15m exit=1 evidence=signal-killed' "$LOG_DIR/rotation.log"
}

@test "OOM text from an EARLIER rotation (before the offset) does not classify this chunk" {
  echo "signal: killed" > "$LOG_DIR/FuzzA.log"
  go() { echo "--- FAIL: FuzzA"; return 1; }
  run_target_group 0 1 2>/dev/null || true
  ! grep -q 'OOM-SUSPECT' "$LOG_DIR/rotation.log"
  [ ! -e "$LOG_DIR/oom-suspect.log" ]
}

@test "an unverified reproducer with a SIGKILL is still quarantined, not alerted, and flagged OOM-SUSPECT" {
  go() { echo x > "$BATS_TEST_TMPDIR/mod/testdata/fuzz/FuzzA/repro1"; echo "signal: killed"; return 137; }
  reproducer_reverifies() { return 1; }
  run_target_group 0 1 2>/dev/null || true
  grep -q 'transient worker death, not alerting' "$LOG_DIR/rotation.log"
  grep -q 'OOM-SUSPECT FuzzA' "$LOG_DIR/rotation.log"
  grep -q '^quarantine FuzzA$' "$BATS_TEST_TMPDIR/calls"
  ! grep -q '^crash ' "$BATS_TEST_TMPDIR/calls"
}

@test "a normal test failure with a reproducer that re-fails is still a crash, not OOM-SUSPECT" {
  go() { echo x > "$BATS_TEST_TMPDIR/mod/testdata/fuzz/FuzzA/repro1"; echo "--- FAIL: FuzzA (1.2s)"; return 1; }
  reproducer_reverifies() { return 0; }
  run_target_group 0 1 2>/dev/null || true
  grep -q '^crash FuzzA 1$' "$BATS_TEST_TMPDIR/calls"
  grep -q '^sat FuzzA$' "$BATS_TEST_TMPDIR/calls"
  ! grep -q 'OOM-SUSPECT' "$LOG_DIR/rotation.log"
  [ ! -e "$LOG_DIR/oom-suspect.log" ]
}

@test "a real crash is not relabelled even if the output also says 'signal: killed'" {
  go() { echo x > "$BATS_TEST_TMPDIR/mod/testdata/fuzz/FuzzA/repro1"; echo "signal: killed"; return 1; }
  reproducer_reverifies() { return 0; }
  run_target_group 0 1 2>/dev/null || true
  grep -q '^crash FuzzA 1$' "$BATS_TEST_TMPDIR/calls"
  ! grep -q 'OOM-SUSPECT' "$LOG_DIR/rotation.log"
}

@test "a plain non-zero exit with no kill signal is not OOM-SUSPECT" {
  go() { echo "--- FAIL: FuzzA (seed)"; return 1; }
  run_target_group 0 1 2>/dev/null || true
  ! grep -q 'OOM-SUSPECT' "$LOG_DIR/rotation.log"
  grep -q '^sat FuzzA$' "$BATS_TEST_TMPDIR/calls"
}

@test "exit 0 is a clean run: saturation recorded, nothing OOM" {
  go() { echo "fuzz: elapsed: 900s, execs: 5000"; return 0; }
  run_target_group 0 1 2>/dev/null || true
  grep -q '^sat FuzzA$' "$BATS_TEST_TMPDIR/calls"
  ! grep -q 'OOM-SUSPECT' "$LOG_DIR/rotation.log"
  [ ! -e "$STATE_DIR/oom" ]
  [ "$CHUNK_OOM_SUSPECT" = 0 ]
}

@test "memory.events absent or without oom_kill is tolerated (empty result, status 0)" {
  FUZZ_CGROUP_EVENTS="$BATS_TEST_TMPDIR/does-not-exist" run cgroup_oom_kills
  [ "$status" -eq 0 ]; [ -z "$output" ]
  printf 'low 0\nhigh 0\n' > "$BATS_TEST_TMPDIR/ev"
  FUZZ_CGROUP_EVENTS="$BATS_TEST_TMPDIR/ev" run cgroup_oom_kills
  [ "$status" -eq 0 ]; [ -z "$output" ]
  go() { return 1; }
  FUZZ_CGROUP_EVENTS="$BATS_TEST_TMPDIR/does-not-exist"
  run_target_group 0 1 2>/dev/null || true
  ! grep -q 'OOM-SUSPECT' "$LOG_DIR/rotation.log"
}

@test "a rise of the cgroup oom_kill counter during a failing chunk is OOM-SUSPECT" {
  FUZZ_CGROUP_EVENTS="$BATS_TEST_TMPDIR/ev"
  printf 'low 0\noom 2\noom_kill 4\n' > "$FUZZ_CGROUP_EVENTS"
  go() { printf 'low 0\noom 3\noom_kill 5\n' > "$BATS_TEST_TMPDIR/ev"; return 1; }
  run_target_group 0 1 2>/dev/null || true
  grep -q 'OOM-SUSPECT FuzzA chunk=15m exit=1 evidence=cgroup-oom_kill+1' "$LOG_DIR/rotation.log"
}

@test "OOM_STATUS_LOG redirects the status line" {
  OOM_STATUS_LOG="$BATS_TEST_TMPDIR/custom.log"
  go() { return 137; }
  run_target_group 0 1 2>/dev/null || true
  [ "$(wc -l < "$OOM_STATUS_LOG")" -eq 1 ]
  [ ! -e "$LOG_DIR/oom-suspect.log" ]
}

@test "oom_summary_line is empty with no events and reports today's count after one" {
  run oom_summary_line
  [ -z "$output" ]
  record_oom_suspect FuzzA 15m 137 exit137 2>/dev/null
  record_oom_suspect FuzzB 15m 137 exit137 2>/dev/null
  run oom_summary_line
  [ "$output" = "OOM-SUSPECT chunks: today 2, yesterday 0" ]
}

@test "FUZZ_OOM_GOMEMLIMIT is exported to go test only when set; default leaves GOMEMLIMIT alone" {
  go() { echo "GOMEMLIMIT=${GOMEMLIMIT-unset}" >> "$BATS_TEST_TMPDIR/env"; return 0; }
  unset GOMEMLIMIT
  run_slice pkgA FuzzA 1s
  FUZZ_OOM_GOMEMLIMIT=1500MiB run_slice pkgA FuzzA 1s
  [ "$(sed -n 1p "$BATS_TEST_TMPDIR/env")" = "GOMEMLIMIT=unset" ]
  [ "$(sed -n 2p "$BATS_TEST_TMPDIR/env")" = "GOMEMLIMIT=1500MiB" ]
  [ -z "${GOMEMLIMIT:-}" ]
}
