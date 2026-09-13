#!/usr/bin/env bash
# Rotation runner for the third-party libs fuzz rig (webauthn/saml/jwt).
# Mirrors the pkcs7 rig: one target per slice, findings moved out so a crasher
# never starves the others. Runs until the systemd unit is stopped.
set -u
export HOME=/root
export PATH=/usr/local/go/bin:/usr/bin:/bin
export GOPATH=/root/go
export GOMODCACHE=/root/go/pkg/mod
export GOCACHE=/root/.cache/go-build
export GOTOOLCHAIN=auto
cd /root/libs-fuzz || exit 1
LOGS=/root/libs-fuzz-logs; FIND=/root/libs-fuzz-findings
mkdir -p "$LOGS" "$FIND"
TARGETS=(FuzzWebAuthnCredentialResponse FuzzJWTParseIDToken FuzzSAMLParseXMLResponse)
SLICE="${FUZZ_SLICE:-8m}"
while true; do
  for tgt in "${TARGETS[@]}"; do
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    echo "[$ts] === fuzzing $tgt for $SLICE ===" | tee -a "$LOGS/rotation.log"
    go test -run='^$' -fuzz="^${tgt}$" -parallel=4 -fuzztime="$SLICE" ./... >>"$LOGS/${tgt}.log" 2>&1
    rc=$?
    d="testdata/fuzz/${tgt}"
    if [ -d "$d" ] && [ -n "$(ls -A "$d" 2>/dev/null)" ]; then
      dest="$FIND/${tgt}/${ts}"; mkdir -p "$dest"; mv "$d"/* "$dest"/ 2>/dev/null
      echo "[$ts] !!! $tgt exited $rc -- reproducer(s) moved to $dest" | tee -a "$LOGS/rotation.log"
    fi
  done
done
