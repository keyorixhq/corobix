#!/usr/bin/env bats
# SCHED=bandit wiring in fuzz-runner.sh, driven through the real main() loop with a
# fake `go` (no fuzzing happens). The fake go logs every fuzz invocation and, when the
# (STOP_AFTER+1)-th arrives, kills the runner, so exactly STOP_AFTER slices complete.

setup_file() {
  ( cd "${BATS_TEST_DIRNAME}/../tools/fuzz-sched" && go build -o "$BATS_FILE_TMPDIR/fuzz-sched" . )
}

setup() {
  T="$BATS_TEST_TMPDIR"
  mkdir -p "$T/mod" "$T/bin" "$T/cache"
  CALLS="$T/calls"; PIDF="$T/pid"; : > "$CALLS"
  cat > "$T/bin/go" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  list) echo "example.com/m/p"; exit 0 ;;
  env) echo "$FAKE_CACHE"; exit 0 ;;
  test)
    if [ "$2" = "-list" ]; then printf 'FuzzA\nFuzzB\nFuzzC\nok\n'; exit 0; fi
    n=$(wc -l < "$FAKE_CALLS")
    if [ "$n" -ge "$FAKE_STOP_AFTER" ]; then kill -TERM "$(cat "$FAKE_PIDFILE")"; sleep 5; exit 1; fi
    echo "$*" >> "$FAKE_CALLS"
    [ -n "${FAKE_NI:-}" ] && echo "fuzz: elapsed: 3s, execs: 100 (33/sec), new interesting: $FAKE_NI (total: 20)"
    if [ -n "${FAKE_CRASH:-}" ]; then echo "Failing input written to testdata/fuzz/x/abc"; exit 1; fi
    exit 0 ;;
esac
exit 0
EOF
  chmod +x "$T/bin/go"
  CONF="$T/fuzz.conf"
  export FAKE_CALLS="$CALLS" FAKE_PIDFILE="$PIDF" FAKE_CACHE="$T/cache" FAKE_NI=4
}

# run_runner <stop_after> [extra conf line...]: runs main() until stop_after slices finished.
run_runner() {
  local stop="$1"; shift
  { printf '%s\n' "MODULE_DIR=$T/mod" "SOURCE_MODE=standalone" "DEFAULT_FUZZTIME=5s" "PARALLEL=2" \
      "STATE_DIR=$T/state" "LOG_DIR=$T/logs" "FINDINGS_DIR=$T/findings"; printf '%s\n' "$@"; } > "$CONF"
  FAKE_STOP_AFTER="$stop" FUZZ_CONF="$CONF" PATH="$T/bin:$PATH" \
    perl -e 'alarm shift; exec @ARGV' 60 bash -c 'echo $$ > "$FAKE_PIDFILE"; exec bash "$1"' _ "${BATS_TEST_DIRNAME}/../fuzz-runner.sh" > "$T/out" 2>&1 || true
}

@test "SCHED unset and SCHED=off run the identical static rotation and touch no scheduler state" {
  run_runner 7
  cp "$CALLS" "$T/calls.unset"; cp "$T/state/rotation-pos" "$T/pos.unset"; : > "$CALLS"
  rm -rf "$T/state" "$T/logs"
  run_runner 7 "SCHED=off"
  diff "$T/calls.unset" "$CALLS"
  diff "$T/pos.unset" "$T/state/rotation-pos"
  [ "$(wc -l < "$CALLS")" -eq 7 ]
  [ ! -e "$T/state/sched" ]
  ! grep -q 'sched' "$T/logs/rotation.log"
  # static rotation: sorted targets, configured duration, wraps after three
  [ "$(awk '{print $NF}' "$CALLS" | sort -u)" = "-fuzztime=5s" ]
  [ "$(sed -E 's/.*-fuzz=\^(Fuzz[ABC])\$.*/\1/' "$CALLS" | tr '\n' ' ')" = "FuzzA FuzzB FuzzC FuzzA FuzzB FuzzC FuzzA " ]
}

@test "SCHED=bandit serves every target's floor first, then records each slice" {
  # 1 s floor / 7 s slices: fake slices last ~0-1 s of wall clock, so a production-sized
  # floor would make "floor met" depend on a clock tick
  sed -e 's/"slice_seconds": 900/"slice_seconds": 7/' -e 's/"min_slice_seconds": 120/"min_slice_seconds": 1/' \
      -e 's/"floor": { "seconds": 300/"floor": { "seconds": 1/' "${BATS_TEST_DIRNAME}/../tools/fuzz-sched/weights.v1.json" > "$T/w.json"
  run_runner 4 "SCHED=bandit" "SCHED_BIN=$BATS_FILE_TMPDIR/fuzz-sched" "SCHED_CONFIG=$T/w.json"
  [ "$(wc -l < "$CALLS")" -eq 4 ]
  # cold start: A, B, C once each at the floor length, then the bandit's own pick
  [ "$(head -n 3 "$CALLS" | grep -c -- '-fuzztime=1s')" -eq 3 ]
  [ "$(head -n 3 "$CALLS" | grep -o -- '-fuzz=\^Fuzz[ABC]' | sort -u | wc -l | tr -d ' ')" -eq 3 ]
  tail -n 1 "$CALLS" | grep -q -- '-fuzztime=7s'
  grep -q 'sched: .* for 1s (floor)' "$T/logs/rotation.log"
  grep -q 'sched: .* for 7s (ucb1)' "$T/logs/rotation.log"
  [ "$(grep -c '"new_interesting": 4' "$T/state/sched/history.json")" -eq 4 ]
  grep -q '"cores": 2' "$T/state/sched/history.json"
  [ "$(cat "$T/state/rotation-pos")" -eq 1 ]   # slice counter: 4 slices over 3 targets
}

@test "SCHED=bandit with a missing scheduler binary falls back to the static slice and says so" {
  run_runner 3 "SCHED=bandit" "SCHED_BIN=$T/nope"
  [ "$(wc -l < "$CALLS")" -eq 3 ]
  [ "$(awk '{print $NF}' "$CALLS" | sort -u)" = "-fuzztime=5s" ]
  grep -q 'static slice instead' "$T/logs/rotation.log"
}

@test "SCHED=bandit does not record a slice that printed no progress line" {
  FAKE_NI="" run_runner 3 "SCHED=bandit" "SCHED_BIN=$BATS_FILE_TMPDIR/fuzz-sched"
  [ ! -e "$T/state/sched/history.json" ]
  grep -q 'printed no progress line this slice' "$T/logs/rotation.log"
}

@test "SCHED=bandit records a failing input as a crash" {
  FAKE_NI="" FAKE_CRASH=1 run_runner 2 "SCHED=bandit" "SCHED_BIN=$BATS_FILE_TMPDIR/fuzz-sched"
  grep -q '"crashes": 1' "$T/state/sched/history.json"
}

@test "an unknown SCHED value is logged and runs the static rotation" {
  run_runner 3 "SCHED=banditt"
  grep -q 'SCHED=banditt is not off|bandit' "$T/logs/rotation.log"
  [ "$(awk '{print $NF}' "$CALLS" | sort -u)" = "-fuzztime=5s" ]
}
