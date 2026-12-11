#!/usr/bin/env bash
# Copy the three target libraries from the Go module cache into <dest>/{pkcs7,jwt,toml}
# as writable trees without upstream *_test.go files (so witness and harness
# packages compile without the upstream test dependencies).
#
# usage: mkclean.sh <dest>
# Library sources (override with env if the cache layout differs):
#   LIB_SRC_PKCS7  github.com/digitorus/pkcs7@v0.0.0-20261104125046-a476de3098e4
#   LIB_SRC_JWT    github.com/golang-jwt/jwt/v5@v5.4.0
#   LIB_SRC_TOML   github.com/pelletier/go-toml/v2@v2.4.3
set -eu

# every action is logged to stdout (lib-log.sh is zsh-only and absent on fz-runner)
act() { echo "mkclean: $1 $2"; }

dest="${1:?usage: mkclean.sh <dest>}"
mc="$(go env GOMODCACHE)"
src_pkcs7="${LIB_SRC_PKCS7:-$mc/github.com/digitorus/pkcs7@v0.0.0-20261104125046-a476de3098e4}"
src_jwt="${LIB_SRC_JWT:-$mc/github.com/golang-jwt/jwt/v5@v5.4.0}"
src_toml="${LIB_SRC_TOML:-$mc/github.com/pelletier/go-toml/v2@v2.4.3}"

mkdir -p "$dest"
for pair in "pkcs7:$src_pkcs7" "jwt:$src_jwt" "toml:$src_toml"; do
  name="${pair%%:*}"
  src="${pair#*:}"
  if [ ! -d "$src" ]; then
    echo "mkclean: ERROR library source missing: $src (set LIB_SRC_${name}; run: go mod download)" >&2
    exit 2
  fi
  if [ -e "$dest/$name" ]; then
    echo "mkclean: ERROR $dest/$name already exists; refusing to overwrite" >&2
    exit 2
  fi
  cp -R "$src" "$dest/$name"
  chmod -R u+w "$dest/$name"
  find "$dest/$name" -name '*_test.go' -type f -delete
  act "copied" "$src -> $dest/$name"
done
