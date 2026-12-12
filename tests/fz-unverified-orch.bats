#!/usr/bin/env bats
# fz-unverified-orch.sh: which quarantined inputs a run picks (fair over functions) and with how many parallel copies it
# replays them. Everything is local: a fixture rig directory, a fake ssh (runs the rig listing and the runner steps in
# this shell), a fake `go` whose "test binary" only records its start and end, and a fake curl that records the ntfy line.
# ORCH_BASE=<older copy of the script> runs the same cases against that copy (red proof); its hard-coded runner checkout
# path is pointed at the fixture, nothing else is changed.

setup() {
  T="$BATS_TEST_TMPDIR"
  ORCH="${ORCH_BASE:-$BATS_TEST_DIRNAME/../ops/fz-unverified-orch.sh}"
  RIG="$T/rig"; WT="$T/wt"; REC="$T/rec.log"; mkdir -p "$RIG" "$WT" "$T/bin" "$T/runnerhome" "$T/home"
  : > "$REC"
  if [ -n "${ORCH_BASE:-}" ]; then sed "s#/home/bench/fu/wt-main#$WT#" "$ORCH" > "$T/orch.sh"; ORCH="$T/orch.sh"; fi
  printf 'fakerig keyorix %s\n' "$RIG" > "$T/unverified.conf"
  echo http://ntfy.invalid/t > "$T/ntfy-url"

  cat > "$T/bin/ssh" <<'EOF'
#!/bin/bash
while [ "$1" = -o ]; do shift 2; done
host=$1; shift
cmd=$*
if [ "$host" = fz-runner ]; then
  export HOME=$FAKE_RUNNER_HOME
  case $cmd in ". /etc/profile.d"*) cmd=${cmd#*fz-tmpdir.sh; } ;; esac
fi
exec bash -c "$cmd"
EOF
  printf '#!/bin/bash\nshift\nexec "$@"\n' > "$T/bin/timeout"
  printf '#!/bin/bash\necho "$*" >> "$FAKE_NTFY_LOG"\n' > "$T/bin/curl"
  cat > "$T/bin/go" <<'EOF'
#!/bin/bash
[ -z "${FAKE_GO_FAIL:-}" ] || { echo "build failed" >&2; exit 1; }
while [ $# -gt 0 ]; do [ "$1" = -o ] && { out=$2; break; }; shift; done
cp "$FAKE_TESTBIN" "$out"; chmod +x "$out"
EOF
  cat > "$T/testbin" <<'EOF'
#!/bin/bash
run=""; for ((i = 1; i <= $#; i++)); do [ "${!i}" = -test.run ] && { j=$((i + 1)); run=${!j}; }; done
echo "start $$ $run" >> "$FAKE_REC"; sleep 0.15; echo "end $$ $run" >> "$FAKE_REC"
fn=${run#^}; fn=${fn%%\$*}; name=${run##*/^}; name=${name%\$}
if [ "$fn" = "${FAKE_FAIL_FN:-}" ]; then echo "--- FAIL: $fn/$name"; echo "    budget.go:9: boom"; exit 1; fi
echo "--- PASS: $fn/$name"
EOF
  # the runner is Linux: BSD xargs (macOS) refuses the long `-I{} sh -c` line, so stand in for GNU `xargs -P n -I{}`
  cat > "$T/bin/xargs" <<'EOF'
#!/bin/bash
P=1; while [ $# -gt 0 ]; do case $1 in -P) P=$2; shift 2 ;; -I) shift 2 ;; -I*) shift ;; *) break ;; esac; done
while read -r line; do
  args=(); for a in "$@"; do args+=("${a//\{\}/$line}"); done
  while [ "$(jobs -rp | wc -l)" -ge "$P" ]; do sleep 0.02; done
  "${args[@]}" &
done
wait
EOF
  chmod +x "$T/bin/"*
}

# quarantine <fn> <count>: <count> unverified-<ts> dirs, one input file each, timestamps 01..count
quarantine() {
  local i
  for ((i = 1; i <= $2; i++)); do
    local d; d="$RIG/$1/unverified-$(printf '202612%02dT000000Z' "$i")"; mkdir -p "$d"
    echo "sig of $1" > "$d/signature.txt"; echo "input $1 $i" > "$d/input"
  done
}

# target <fn> [env|import]: the test package of <fn>; optionally one that uses the shared Postgres
target() {
  mkdir -p "$WT/$1"; printf 'package p\nfunc %s(f *testing.F) {}\n' "$1" > "$WT/$1/${1}_test.go"
  case "${2:-}" in
    env) printf 'package p\nvar dsn = os.Getenv("KEYORIX_TEST_PG_DSN")\n' > "$WT/$1/pg_test.go" ;;
    import) printf 'package p\nimport _ "example.test/internal/testutil/pgdsn"\n' > "$WT/$1/pg_test.go" ;;
  esac
}

orch() {
  run env PATH="$T/bin:$PATH" HOME="$T/home" FAKE_RUNNER_HOME="$T/runnerhome" FAKE_TESTBIN="$T/testbin" FAKE_REC="$REC" \
    FAKE_NTFY_LOG="$T/ntfy.log" FU_SSH="$T/bin/ssh" FU_RUNNER=fz-runner FU_WORK="$T/work" FU_STATE="$T/work/state.tsv" \
    FU_CONF="$T/unverified.conf" FU_NTFY_FILE="$T/ntfy-url" FU_TOOLS="$BATS_TEST_DIRNAME/.." FU_PG_DSN_FILE="$T/no-dsn" FU_WT_KEYORIX="$WT" \
    FU_RUNS=4 FU_PAR=3 FU_ROTATE=0 "$@" bash "$ORCH"
}

results() { echo "$T/work/$(date -u +%F)/results.tsv"; }
# picked <fn>: inputs of <fn> that this run replayed
picked() { awk -F'\t' -v f="$1" '{ split($1, a, "/"); if (a[2] == f) n++ } END { print n + 0 }' "$(results)"; }
# maxpar <fn>: most copies of <fn> that ran at the same time
maxpar() { awk -v f="$1" '$3 ~ "^\\^" f "\\$" { c += ($1 == "start") ? 1 : -1; if (c > m) m = c } END { print m + 0 }' "$REC"; }

layout() {   # the shape of the real quarantine: one big function sorted first, the small ones after it
  quarantine FuzzAlpha 4; quarantine FuzzBeta 5; quarantine FuzzCrossReplicaInvariants 30
  quarantine FuzzMySQLResponseMixing 1; quarantine FuzzPgxHandshake 2
  target FuzzAlpha; target FuzzBeta import; target FuzzCrossReplicaInvariants env; target FuzzMySQLResponseMixing; target FuzzPgxHandshake
}

@test "a function with 30 entries gets FU_PER_FN slots, the small functions are reached" {
  layout
  orch
  [ "$status" -eq 0 ]
  [ "$(picked FuzzCrossReplicaInvariants)" -eq 3 ]
  [ "$(picked FuzzPgxHandshake)" -eq 2 ]
  [ "$(picked FuzzMySQLResponseMixing)" -eq 1 ]
  [ "$(picked FuzzAlpha)" -eq 3 ]
  [ "$(picked FuzzBeta)" -eq 3 ]
}

@test "FU_PER_FN is honoured" {
  layout
  orch FU_PER_FN=1
  [ "$(picked FuzzCrossReplicaInvariants)" -eq 1 ]
  [ "$(picked FuzzPgxHandshake)" -eq 1 ]
  [ "$(wc -l < "$(results)" | tr -d ' ')" -eq 5 ]
}

@test "the oldest quarantine of a function goes first" {
  layout
  orch FU_PER_FN=2
  grep -q 'FuzzCrossReplicaInvariants/20261201T000000Z/' "$(results)"
  grep -q 'FuzzCrossReplicaInvariants/20261202T000000Z/' "$(results)"
  ! grep -q 'FuzzCrossReplicaInvariants/20261203T000000Z/' "$(results)"
}

@test "postgres-stateful packages run one copy at a time, the others FU_PAR" {
  layout
  orch
  [ "$(maxpar FuzzCrossReplicaInvariants)" -eq 1 ]   # reads KEYORIX_TEST_PG_DSN itself
  [ "$(maxpar FuzzBeta)" -eq 1 ]                     # imports a testutil helper that does
  [ "$(maxpar FuzzAlpha)" -eq 3 ]
  [ "$(maxpar FuzzPgxHandshake)" -eq 3 ]
}

@test "fewer inputs than FU_MAX: all are taken and the ntfy line says every function was reached" {
  quarantine FuzzAlpha 2; quarantine FuzzBeta 1; target FuzzAlpha; target FuzzBeta
  orch
  [ "$(wc -l < "$(results)" | tr -d ' ')" -eq 3 ]
  [[ "$output" == *"reached 2 of 2 function"* ]]
  [[ "$output" != *"not reached"* ]]
  grep -q -- '-d fz-unverified [0-9-]*: ok\. 3 input(s) replayed' "$T/ntfy.log"
  ! grep -q 'fya:' "$T/ntfy.log"
}

@test "with fewer slots than functions the ntfy line names what was not reached, and the start rotates" {
  layout
  orch FU_MAX=4
  [ "$(picked FuzzPgxHandshake)" -eq 0 ]
  [[ "$output" == *"reached 4 of 5 function"* ]]
  [[ "$output" == *"not reached (1): FuzzPgxHandshake"* ]]
  ! grep -q 'coverage' "$T/ntfy.log"     # one day short of full coverage is normal: no message
  rm -rf "$T/work"
  orch FU_MAX=4 FU_ROTATE=4
  [ "$(picked FuzzPgxHandshake)" -eq 1 ]
  [ "$(picked FuzzAlpha)" -eq 1 ]
  [[ "$output" == *"not reached (1): FuzzMySQLResponseMixing"* ]]
}

@test "an input already in the state file does not use a slot" {
  quarantine FuzzAlpha 2; target FuzzAlpha
  mkdir -p "$T/work"; echo 'fakerig/FuzzAlpha/20261201T000000Z/input' > "$T/work/state.tsv"
  orch
  [ "$(picked FuzzAlpha)" -eq 1 ]
  grep -q 'FuzzAlpha/20261202T000000Z/' "$(results)"
}

# --- what the ntfy lines say -------------------------------------------------

@test "nothing reproduced: one plain line, priority 1, no fya" {
  quarantine FuzzAlpha 2; target FuzzAlpha
  orch
  [ "$status" -eq 0 ]
  [ "$(wc -l < "$T/ntfy.log" | tr -d ' ')" -eq 1 ]
  grep -q 'Priority: 1' "$T/ntfy.log"
  grep -q -- '-d fz-unverified [0-9-]*: ok\. 2 input(s) replayed 4 times each under load, none reproduced\.' "$T/ntfy.log"
  ! grep -q 'fya:' "$T/ntfy.log"
}

@test "an input that reproduces: fya first, the function and k of n replays, priority 4, exit 2" {
  quarantine FuzzAlpha 1; quarantine FuzzBeta 1; target FuzzAlpha; target FuzzBeta
  orch FAKE_FAIL_FN=FuzzAlpha
  [ "$status" -eq 2 ]
  grep -q 'Priority: 4' "$T/ntfy.log"
  grep -q -- '-d fya: fz-unverified [0-9-]*: FuzzAlpha failed 4 of 4 replays under load' "$T/ntfy.log"
  grep -q 'Next: triage it (1 other input(s) did not reproduce, 0 not run)' "$T/ntfy.log"
  ! grep -q 'FuzzBeta failed' "$T/ntfy.log"
}

@test "an input in ERROR three runs in a row: fya with the function and the reason, only at the third run" {
  quarantine FuzzAlpha 1; target FuzzAlpha
  orch FAKE_GO_FAIL=1; orch FAKE_GO_FAIL=1
  ! grep -q 'fya:' "$T/ntfy.log"
  orch FAKE_GO_FAIL=1
  grep -q 'Priority: 3' "$T/ntfy.log"
  grep -q -- '-d fya: fz-unverified [0-9-]*: 1 input(s) could not be replayed 3 runs in a row, so nothing checks them: FuzzAlpha (build failed)' "$T/ntfy.log"
}

@test "coverage: silent after one short day, a plain line naming the blind functions after two short days in a row" {
  layout
  yday=$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc) - d.timedelta(days=1)).date())')
  mkdir -p "$T/work/$yday"
  printf 'FuzzAlpha\t4\t3\nFuzzBeta\t5\t3\nFuzzCrossReplicaInvariants\t30\t3\nFuzzMySQLResponseMixing\t1\t1\nFuzzPgxHandshake\t2\t0\n' > "$T/work/$yday/fns.tsv"
  : > "$T/work/$yday/results.tsv"
  orch FU_MAX=4
  grep -q 'Priority: 2' "$T/ntfy.log"
  grep -q 'coverage gap, not urgent: reached share below 100% on' "$T/ntfy.log"
  grep -q 'never reached on both days (1): FuzzPgxHandshake' "$T/ntfy.log"
  ! grep -q 'fya:' "$T/ntfy.log"
}
