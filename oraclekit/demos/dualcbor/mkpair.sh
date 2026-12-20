#!/bin/sh
# Builds a scratch module holding two released versions of one library under
# different import paths (old/, new/), from the Go module cache (offline when
# both versions are cached). Usage: mkpair.sh <out-dir> [old-version] [new-version]
# The out dir is created fresh and must not exist. Nothing outside it is written.
set -eu
out=${1:?usage: mkpair.sh <out-dir> [old] [new]}
oldv=${2:-v2.7.0}
newv=${3:-v2.10.0}
lib=github.com/fxamacker/cbor/v2
here=$(cd "$(dirname "$0")" && pwd)
[ -e "$out" ] && { echo "mkpair: $out exists, refusing to reuse it" >&2; exit 1; }
mkdir -p "$out"
for pair in "old:$oldv" "new:$newv"; do
	name=${pair%%:*}
	ver=${pair#*:}
	echo "mkpair: fetching $lib@$ver from the module cache" >&2
	dir=$(go mod download -json "$lib@$ver" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')
	[ -n "$dir" ] || { echo "mkpair: $lib@$ver is not downloadable" >&2; exit 1; }
	mkdir "$out/$name"
	cp "$dir"/*.go "$out/$name/"
	chmod u+w "$out/$name"/*.go
	rm -f "$out/$name"/*_test.go
	echo "mkpair: $name = $ver, rewriting the import path to dualpair/$name" >&2
	for f in "$out/$name"/*.go; do
		sed "s|$lib|dualpair/$name|g" "$f" > "$f.tmp" && mv "$f.tmp" "$f"
	done
done
cp "$here/adapter_test.go" "$out/adapter_test.go"
cat > "$out/go.mod" <<MOD
module dualpair

go 1.24

require github.com/keyorixhq/fuzz-harness/oraclekit v0.0.0

replace github.com/keyorixhq/fuzz-harness/oraclekit => $here/../..
MOD
(cd "$out" && go mod tidy >&2)
echo "mkpair: ready in $out (run: cd $out && go test -tags dualpair -v ./...)" >&2
