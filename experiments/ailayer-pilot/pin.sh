#!/usr/bin/env bash
# pin.sh <library> <advisory-id>: see tools/pin.sh (checks out the vulnerable
# commit of a kept advisory by hash into the scratch directory).
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/tools/pin.sh" "$@"
