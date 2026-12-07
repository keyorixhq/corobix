#!/usr/bin/env bash
# Calibration: plant one defect per oracle into temp copies of etree and
# goxmldsig (the module cache is never touched) and check the harness flags
# it; then run an unpatched control and require zero unwaived flags.
# Waivers stay ON in every run so the known differences (K1, K2) cannot
# mask or fake a result. Usage: ./plant.sh   (about a minute, no fuzzing)
set -u
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"
mod="$(go env GOMODCACHE)"
ver_e="$(go list -m -f '{{.Version}}' github.com/beevik/etree)"
ver_d="$(go list -m -f '{{.Version}}' github.com/russellhaering/goxmldsig)"
work="$(mktemp -d)"
trap 'chmod -R u+w "$work"; rm -rf "$work" go.plant.mod go.plant.sum' EXIT

fresh() { # fresh <name>: unpatched copies of both libraries under $work/<name>
  mkdir -p "$work/$1"
  cp -R "$mod/github.com/beevik/etree@$ver_e" "$work/$1/etree"
  cp -R "$mod/github.com/russellhaering/goxmldsig@$ver_d" "$work/$1/dsig"
  chmod -R u+w "$work/$1"
}
patch() { # patch <file> <old> <new>   (python, exact single replacement)
  python3 - "$1" "$2" "$3" <<'EOF'
import sys
p, old, new = sys.argv[1:4]
s = open(p).read()
assert s.count(old) == 1, (p, old, s.count(old))
open(p, "w").write(s.replace(old, new))
EOF
}
run() { # run <name>: test with the copies under $work/<name>; prints output
  cp go.mod go.plant.mod; cp go.sum go.plant.sum
  go mod edit -modfile=go.plant.mod \
    -replace "github.com/beevik/etree=$work/$1/etree" \
    -replace "github.com/russellhaering/goxmldsig=$work/$1/dsig"
  go test -modfile=go.plant.mod -count=1 -run 'Fuzz' . 2>&1
}

fail=0
expect() { # expect <name> <oracle>
  out="$(run "$1")"
  if grep -q "$2" <<<"$out"; then echo "FLAGGED  $1 -> $2"
  else echo "MISSED   $1 (wanted $2)"; fail=1; fi
}

fresh p1; patch "$work/p1/etree/etree.go" \
  '_, err := d.Element.readFrom(bytes.NewReader(b), d.ReadSettings)' \
  '_, err := d.Element.readFrom(bytes.NewReader(bytes.ReplaceAll(b, []byte("<!--"), []byte("<!-x"))), d.ReadSettings)'
expect p1 "PARSE-SIBLINGS"

fresh p2; patch "$work/p2/dsig/canonicalize.go" \
  'return canonicalSerialize(canonicalPrep(el, true, c.comments))' \
  'el.CreateAttr("zz", "1"); return canonicalSerialize(canonicalPrep(el, true, c.comments))'
expect p2 "CANON-PURE: C14N 1.1"

fresh p3; patch "$work/p3/dsig/canonicalize.go" \
  'return canonicalSerialize(canonicalPrep(inputXMLCopy, true, c.comments))' \
  'b, err := canonicalSerialize(canonicalPrep(inputXMLCopy, true, c.comments)); return append(b, 0x0a), err'
expect p3 "C14N-SIBLINGS"

fresh p4; patch "$work/p4/etree/etree.go" \
  "		w.WriteByte('>')
		for _, c := range e.Child {
			c.WriteTo(w, s)
		}" \
  "		w.WriteByte('>')
		for _, c := range e.Child {
			c.WriteTo(w, s)
		}
		if !s.CanonicalEndTags {
			w.WriteByte(' ')
		}"
expect p4 "SIGN-DIGEST"

fresh control
out="$(run control)"
if grep -q -e '--- FAIL' <<<"$out"; then echo "CONTROL  FAILED (unwaived flags)"; fail=1
else echo "CONTROL  clean (0 flags, waivers on)"; fi

# VERIFY-SIBLINGS has no planted defect: K2 is a natural instance. Check it
# still fires with waivers off, so the oracle cannot silently go dead.
if WAVE1_NO_WAIVERS=1 go test -count=1 -run 'FuzzDsigSignVerifySiblings' . 2>&1 | grep -q 'VERIFY-SIBLINGS'; then
  echo "FLAGGED  natural K2 -> VERIFY-SIBLINGS (waivers off)"
else echo "MISSED   natural K2"; fail=1; fi
exit $fail
