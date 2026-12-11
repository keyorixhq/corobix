#!/usr/bin/env bash
# install-crbx-fz.sh — put a crbx-fz binary on PATH for a CI job. First match wins:
#   1. crbx-fz is already on PATH (a runner image or a self-hosted runner that has it): use it.
#   2. CRBXFZ_SRC_DIR: a checkout that holds engine/ (the directory that contains engine/): build from it.
#   3. CRBXFZ_MODULE_VERSION: `go install` the published module at that version (the main path; the value is
#      set when the engine is released and stays unset in the repository).
#   4. Explicit opt-in only: CRBXFZ_SRC_REPO (owner/name, default keyorixhq/corobix) or CRBXFZ_SRC_TOKEN:
#      shallow-clone CRBXFZ_SRC_REF (a tag, default main) and build. The token is only for a private fork or
#      mirror, needs read access only, and is never written to disk or printed.
# The binary goes to CRBXFZ_BIN_DIR (default $HOME/.local/bin), which is added to GITHUB_PATH when set.
set -euo pipefail
BIN_DIR=${CRBXFZ_BIN_DIR:-$HOME/.local/bin}
say() { echo "install-crbx-fz: $*" >&2; }
done_with() { "$1" version >&2 || { say "the binary does not run"; exit 1; }; exit 0; }

if command -v crbx-fz >/dev/null 2>&1; then say "using $(command -v crbx-fz)"; done_with crbx-fz; fi
command -v go >/dev/null 2>&1 || { say "no crbx-fz on PATH and no go to build one"; exit 1; }
mkdir -p "$BIN_DIR"
add_path() { [ -n "${GITHUB_PATH:-}" ] && echo "$BIN_DIR" >> "$GITHUB_PATH"; PATH="$BIN_DIR:$PATH"; export PATH; }

if [ -n "${CRBXFZ_SRC_DIR:-}" ]; then
  [ -f "$CRBXFZ_SRC_DIR/engine/go.mod" ] || { say "$CRBXFZ_SRC_DIR/engine/go.mod not found"; exit 1; }
  say "building from $CRBXFZ_SRC_DIR"
  (cd "$CRBXFZ_SRC_DIR/engine" && go build -o "$BIN_DIR/crbx-fz" ./cmd/crbx-fz)
elif [ -n "${CRBXFZ_MODULE_VERSION:-}" ]; then
  say "go install crbx-fz@$CRBXFZ_MODULE_VERSION"
  GOBIN="$BIN_DIR" go install "github.com/keyorixhq/corobix/engine/cmd/crbx-fz@$CRBXFZ_MODULE_VERSION"
elif [ -n "${CRBXFZ_SRC_TOKEN:-}" ] || [ -n "${CRBXFZ_SRC_REPO:-}" ]; then
  repo=${CRBXFZ_SRC_REPO:-keyorixhq/corobix}; ref=${CRBXFZ_SRC_REF:-main}
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  say "building $repo@$ref"
  # the token goes through a one-shot askpass helper, not into the URL, the git config or the log
  # shellcheck disable=SC2016 # the helper expands the variable when git runs it, not now
  printf '#!/bin/sh\necho "$CRBXFZ_SRC_TOKEN"\n' > "$tmp/askpass"; chmod 700 "$tmp/askpass"
  user=; [ -n "${CRBXFZ_SRC_TOKEN:-}" ] && user=x-access-token@
  GIT_ASKPASS="$tmp/askpass" GIT_TERMINAL_PROMPT=0 git clone -q --depth 1 --branch "$ref" "https://${user}github.com/$repo.git" "$tmp/src" 2>&1 | sed 's/x-access-token[^ ]*//' >&2 || true
  [ -d "$tmp/src/engine" ] || { say "could not clone $repo@$ref (a commit id needs CRBXFZ_SRC_DIR instead; check the token)"; exit 1; }
  (cd "$tmp/src/engine" && go build -o "$BIN_DIR/crbx-fz" ./cmd/crbx-fz)
else
  say "nothing to install from: set CRBXFZ_SRC_DIR, CRBXFZ_SRC_REPO, CRBXFZ_SRC_TOKEN or CRBXFZ_MODULE_VERSION (or put crbx-fz on PATH)"
  exit 1
fi
add_path
done_with "$BIN_DIR/crbx-fz"
