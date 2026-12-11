#!/usr/bin/env bash
# compile.sh: build-only check of ONE generated harness (AI-HARNESS-3 phase A).
# Usage: ops/ai-harness-3/compile.sh LIB FUNDIR ATTEMPT
#   LIB     pkcs7 | jwt-v5 | go-toml-v2 | go-toml-v2-internal
#   FUNDIR  directory name of the harness, e.g. h01_pkcs7_Decrypt
#   ATTEMPT 1..3
# Steps (nothing is ever executed: no go test run, no fuzzing, no harness run):
#   1. text check, design note 3.7: refuse imports of os/exec, net, syscall, unsafe
#   2. go vet            (type-checks and compiles the package and its test file)
#   3. go test -run '^$' -c -o FILE   (links the test binary, does NOT run it; FILE removed)
#   4. crbx-fz check     (the engine's syntax-tree static check, no --seeds, so it runs nothing)
# GOPROXY=off, module cache only. Writes attempts/FUNDIR/attemptN.log and appends a
# line to results-attempts.tsv. For go-toml-v2-internal the harness is copied into a
# throwaway copy of the module under .scratch/ (internal packages are only
# importable from inside the module); the module cache itself is never written.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
exp=$repo/experiments/ai-harness-3
lib=${1:?lib} fun=${2:?fundir} att=${3:?attempt}
mdir=$exp/harnesses/$lib
src=$mdir/$fun
log=$exp/attempts/$fun/attempt$att.log
mkdir -p "$exp/attempts/$fun" "$repo/.scratch"
: > "$log"
say() { echo "$*" >> "$log"; }
[ -f "$src/fuzz_test.go" ] || { echo "compile.sh: $src/fuzz_test.go missing" >&2; exit 2; }
cp "$src/fuzz_test.go" "$exp/attempts/$fun/attempt${att}_fuzz_test.go.txt"

export GOPROXY=off GOSUMDB=off GOFLAGS=-mod=mod
vet=skip build=skip check=skip imp=ok

if grep -nE '"(os/exec|net|syscall|unsafe)"' "$src/fuzz_test.go" >> "$log" 2>&1; then
  imp=REFUSED
  say "text check: forbidden import (see above)"
fi

if [ "$imp" = ok ]; then
  if [ "$lib" = go-toml-v2-internal ]; then
    mod=${GOMODCACHE:-$(go env GOMODCACHE)}/github.com/pelletier/go-toml/v2@v2.4.3
    work=$repo/.scratch/modcopy-gotoml
    mkdir -p "$work"
    if [ ! -f "$work/go.mod" ]; then
      cp -R "$mod/." "$work/"
      chmod -R u+w "$work"
      say "copied module to $work"
    fi
    mkdir -p "$work/aiharness3/$fun"
    cp "$src/fuzz_test.go" "$work/aiharness3/$fun/fuzz_test.go"
    pkgdir=$work
    pkg=./aiharness3/$fun
  else
    pkgdir=$mdir
    pkg=./$fun
  fi
  say "== go vet $pkg (in $pkgdir)"
  if (cd "$pkgdir" && go vet "$pkg") >> "$log" 2>&1; then vet=ok; else vet=FAIL; fi
  if [ "$vet" = ok ]; then
    tb=$repo/.scratch/aih3-$fun.test
    say "== go test -run '^\$' -c $pkg"
    if (cd "$pkgdir" && go test -run '^$' -c -o "$tb" "$pkg") >> "$log" 2>&1; then build=ok; else build=FAIL; fi
    rm -f "$tb"
  fi
  cb=$repo/.scratch/crbx-fz
  [ -x "$cb" ] || (cd "$repo/engine" && go build -o "$cb" ./cmd/crbx-fz) >> "$log" 2>&1
  say "== crbx-fz check (static, no --seeds)"
  if "$cb" check "$src" >> "$log" 2>&1; then check=ok; else check=FAIL; fi
fi
printf '%s\t%s\t%s\timports=%s\tvet=%s\ttestc=%s\tcheck=%s\n' "$fun" "$lib" "$att" "$imp" "$vet" "$build" "$check" | tee -a "$exp/results-attempts.tsv"
