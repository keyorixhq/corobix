#!/bin/bash
# sync.sh LIBCOPY : copy the harness into a copy of the pinned library (aiharness3/pkcs7/{lc,fuzzutil})
set -e
here="$(cd "$(dirname "$0")/.." && pwd)"
rm -rf "$1/aiharness3/pkcs7" && mkdir -p "$1/aiharness3/pkcs7"
cp -r "$here/harnesses/pkcs7/lc" "$here/harnesses/pkcs7/fuzzutil" "$1/aiharness3/pkcs7/"
