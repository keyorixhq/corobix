#!/bin/bash
# run_mutant.sh <base_dir> <rel_file> <line> <operator> <pkg_rel> <stage> <workdir> [target1] [target2]
# stage: stage1 (unit tests) | stage2 (seed corpus of target1/2) | stage3 (timed fuzz of target1/2)
set -uo pipefail
BASE="$1"; RELFILE="$2"; LINE="$3"; OP="$4"; PKG="$5"; STAGE="$6"; WORKDIR="$7"
shift 7
TARGETS=("$@")

mkdir -p "$WORKDIR"
MUTFILE="$WORKDIR/mutated.go"
python3 /home/andrei/mut-work/mutate.py apply "$BASE/$RELFILE" "$LINE" "$OP" > "$MUTFILE" 2>"$WORKDIR/mutate.err"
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
export GOCACHE="${GOCACHE:-/home/andrei/mut-work/gocache-coverage}"
export GOMAXPROCS=2
GO=/snap/go/current/bin/go
PKGDIR="./$PKG"
cd "$BASE" || exit 1

run_go_test() {
  local runpat="$1"; local timeout_s="$2"; local extra=("${@:3}")
  timeout "$timeout_s" $GO test "$PKGDIR" -overlay="$WORKDIR/overlay.json" -run "$runpat" "${extra[@]}" > "$WORKDIR/test.log" 2>&1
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
      r=$(timeout 220 $GO test "$PKGDIR" -overlay="$WORKDIR/overlay.json" -run '^$' -fuzz "^${t}\$" -fuzztime 180s -parallel 2 > "$WORKDIR/test.log" 2>&1; echo $?)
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
