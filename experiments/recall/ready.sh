#!/usr/bin/env bash
# Make each benchmark tree loadable offline: fill go.sum, vendor dependencies. Copies only, originals untouched.
cd ~/proj/recall-bench || exit 1
export GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=mod
: > ready.log
for d in B*/vuln B*/fixed; do
  ( cd "$d" || exit 9
    s=0
    go mod tidy -e > .ready.tidy 2>&1 || s=$?
    GOFLAGS= go mod vendor > .ready.vendor 2>&1 || s=$((s+10))
    rm -f .ready.tidy.keep
    echo "$d tidy+vendor rc=$s vendor=$( [ -d vendor ] && echo yes || echo no ) size=$(du -sk . | cut -f1)KB" ) >> ready.log
done
echo DONE >> ready.log
