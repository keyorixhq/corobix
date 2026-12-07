#!/usr/bin/env bash
# Planted-defect self-test for the kin-openapi sibling oracles.
# Each plant edits one file in a throwaway copy of the module and is wired in
# with a temporary -modfile replace (Go refuses overlays on module-cache files;
# the module cache itself is never modified). Control (no plant) must pass;
# every plant must fail with the expected oracle name, otherwise the oracle
# cannot see that defect class.
set -u
cd "$(dirname "$0")"
export GOWORK=off
D=$(go list -m -f '{{.Dir}}' github.com/getkin/kin-openapi)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
rc=0

run() { # name expected-pattern modfile(or "")
  local name=$1 want=$2 mf=$3 out st
  if [ -n "$mf" ]; then out=$(go test -count=1 -modfile="$mf" ./... 2>&1); else out=$(go test -count=1 ./... 2>&1); fi
  st=$?
  if [ -z "$want" ]; then
    if [ $st -eq 0 ]; then echo "PASS  $name: control clean"; else echo "FAIL  $name: control flagged"; echo "$out" | tail -5; rc=1; fi
  else
    if [ $st -ne 0 ] && echo "$out" | grep -q "$want"; then echo "PASS  $name: flagged ($want)"; else echo "FAIL  $name: expected '$want', status=$st"; echo "$out" | tail -5; rc=1; fi
  fi
}

plant() { # name file "old=>>new"
  local name=$1 file=$2 expr=$3
  rm -rf "${W:?}/$name"; cp -R "$D" "$W/$name"; chmod -R u+w "$W/$name"
  python3 - "$W/$name/openapi3/$file" "$expr" <<'PYEOF'
import sys
p, e = sys.argv[1], sys.argv[2]
old, new = e.split("=>>")
s = open(p).read()
assert s.count(old) == 1, "plant anchor must match exactly once: %r (%d)" % (old, s.count(old))
open(p, "w").write(s.replace(old, new))
PYEOF
  cp go.mod "$W/$name.mod"; cp go.sum "$W/$name.sum"
  printf '\nreplace github.com/getkin/kin-openapi => %s\n' "$W/$name" >> "$W/$name.mod"
}

run control "" ""

plant multi-skips-minimum schema_3point0_validator.go 'if v := schema.Min; v != nil && !(*v <= value) {=>>if v := schema.Min; v != nil && !(*v <= value) && !settings.multiError {'
run plant-visit-multi-minimum 'VISIT:' "$W/multi-skips-minimum.mod"

plant legacy-skips-minimum schema_3point0_validator.go 'if v := schema.Min; v != nil && !(*v <= value) {=>>if v := schema.Min; v != nil && !(*v <= value) && false {'
run plant-j2020-legacy-minimum 'J2020:' "$W/legacy-skips-minimum.mod"

plant reader-rewrites-keyword loader.go 'data, err := io.ReadAll(reader)=>>data, err := io.ReadAll(reader); data = []byte(strings.ReplaceAll(string(data), "minLength", "minLengtX"))'
run plant-load-reader-rewrite 'LOAD-' "$W/reader-rewrites-keyword.mod"

exit $rc
