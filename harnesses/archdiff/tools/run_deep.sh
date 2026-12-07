#!/bin/bash
# Deeper mutation pass (bigger corpora). usage: run_deep.sh WORKROOT SEEDS_DIR
set -u
W=${1:-/tmp/ad-deep}
SEEDS=${2:-/tmp/ad-seeds/dd}
cd "$(dirname "$0")/.."
mkdir -p "$W"
for a in uw1-goxmldsig uw1-cbor uw1-uritemplate uw1-yaml kx-libconformance uw1-pkcs8 kx-aead crypto-std; do
  echo "=== $a $(date -u +%H:%M:%S)"
  python3 archdiff.py run --adapter "$a" --profile full --work "$W/$a" --maxin 12000 --muts 200 2>&1 | tail -12
done
echo "=== dd-linux $(date -u +%H:%M:%S)"
python3 archdiff.py run --adapter dd-linux --profile linux --src "$SEEDS" --work "$W/dd-linux" --maxin 4000 --muts 5 2>&1 | tail -6
echo "=== dd-darwin $(date -u +%H:%M:%S)"
python3 archdiff.py run --adapter dd-darwin --profile darwin --src "$SEEDS" --work "$W/dd-darwin" --maxin 4000 --muts 5 2>&1 | tail -6
echo "=== done $(date -u +%H:%M:%S)"
