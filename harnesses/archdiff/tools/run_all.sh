#!/bin/bash
# Apply archdiff to every adapter in sequence (Mac stays niced; pve01 limits are enforced by the driver).
# usage: run_all.sh WORKROOT SEEDS_DIR
set -u
W=${1:-/tmp/ad-apply}
SEEDS=${2:-/tmp/ad-seeds/dd}
cd "$(dirname "$0")/.."
mkdir -p "$W"
for a in uw1-pkcs8 uw1-cbor uw1-yaml uw1-uritemplate uw1-jsonschema uw1-goxmldsig uw1-mongoscram kx-libconformance kx-aead crypto-std; do
  echo "=== $a $(date -u +%H:%M:%S)"
  python3 archdiff.py run --adapter "$a" --profile full --work "$W/$a" --maxin 1500 2>&1 | tail -12
done
echo "=== dd-linux $(date -u +%H:%M:%S)"
python3 archdiff.py run --adapter dd-linux --profile linux --src "$SEEDS" --work "$W/dd-linux" --maxin 800 --muts 1 2>&1 | tail -12
echo "=== dd-darwin $(date -u +%H:%M:%S)"
python3 archdiff.py run --adapter dd-darwin --profile darwin --src "$SEEDS" --work "$W/dd-darwin" --maxin 800 --muts 1 2>&1 | tail -12
echo "=== done $(date -u +%H:%M:%S)"
