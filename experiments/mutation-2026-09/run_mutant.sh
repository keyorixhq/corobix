#!/bin/bash
# run_mutant.sh <base_dir> <rel_file> <line> <operator> <pkg_rel> <stage> <workdir> [target1] [target2]
# stage: stage1 (unit tests) | stage2 (seed corpus of target1/2) | stage3 (timed fuzz of target1/2)
set -uo pipefail
MUT_HOME="${MUT_HOME:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
BASE="$1"; RELFILE="$2"; LINE="$3"; OP="$4"; PKG="$5"; STAGE="$6"; WORKDIR="$7"
shift 7
TARGETS=("$@")

mkdir -p "$WORKDIR"
MUTFILE="$WORKDIR/mutated.go"
python3 "$MUT_HOME/mutate.py" apply "$BASE/$RELFILE" "$LINE" "$OP" > "$MUTFILE" 2>"$WORKDIR/mutate.err"
RC=$?
if [ $RC -ne 0 ]; then
  echo "NOT_APPLICABLE"
  exit 0
fi

ABS_ORIG="$BASE/$RELFILE"
cat > "$WORKDIR/overlay.json" <<EOF
{"Replace": {"$ABS_ORIG": "$MUTFILE"}}
EOF

export GOWORK=off
export GOCACHE="${GOCACHE:-$MUT_HOME/gocache}"
export GOMAXPROCS=2
GO="${GO:-go}"
PKGDIR="./$PKG"
cd "$BASE" || exit 1

# GNU timeout is missing on macOS: fall back to gtimeout, then to python3.
# Exit status 124 means the time limit was hit, as with GNU timeout.
with_timeout() {
  local secs="$1"; shift
  if command -v timeout >/dev/null 2>&1; then timeout "$secs" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then gtimeout "$secs" "$@"
  else
    python3 - "$secs" "$@" <<'PY'
import subprocess, sys
secs, cmd = float(sys.argv[1]), sys.argv[2:]
p = subprocess.Popen(cmd, start_new_session=True)
try:
    sys.exit(p.wait(timeout=secs))
except subprocess.TimeoutExpired:
    import os, signal
    os.killpg(p.pid, signal.SIGKILL)
    p.wait()
    sys.exit(124)
PY
  fi
}

run_go_test() {
  local runpat="$1"; local timeout_s="$2"; local extra=("${@:3}")
  with_timeout "$timeout_s" $GO test "$PKGDIR" -overlay="$WORKDIR/overlay.json" -run "$runpat" "${extra[@]}" > "$WORKDIR/test.log" 2>&1
  echo $?
}

case "$STAGE" in
  stage1)
    STAGE1_TIMEOUT=150
    if [ "$PKG" = "internal/netutil" ]; then
      STAGE1_TIMEOUT=30
    fi
    if [ -n "${STAGE1_TIMEOUT_OVERRIDE:-}" ]; then
      STAGE1_TIMEOUT="$STAGE1_TIMEOUT_OVERRIDE"
    fi
    RC=$(run_go_test '.' "$STAGE1_TIMEOUT")
    ;;
  stage2)
    RC=1
    for t in "${TARGETS[@]}"; do
      [ -z "$t" ] && continue
      r=$(run_go_test "^${t}\$" 90)
      if [ "$r" != "0" ]; then RC=$r; break; fi
      RC=0
    done
    ;;
  stage3)
    RC=1
    for t in "${TARGETS[@]}"; do
      [ -z "$t" ] && continue
      r=$(with_timeout 220 $GO test "$PKGDIR" -overlay="$WORKDIR/overlay.json" -run '^$' -fuzz "^${t}\$" -fuzztime 180s -parallel 2 > "$WORKDIR/test.log" 2>&1; echo $?)
      if [ "$r" != "0" ]; then RC=$r; break; fi
      RC=0
    done
    ;;
esac

if [ "$RC" = "124" ]; then
  echo "TIMEOUT"
elif grep -q '\[build failed\]' "$WORKDIR/test.log" 2>/dev/null; then
  echo "BUILD_FAIL"
elif [ "$RC" = "0" ]; then
  echo "SURVIVED"
else
  echo "KILLED"
fi
