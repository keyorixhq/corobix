#!/usr/bin/env bash
# Last step: pack the results with checksums so they can be pulled and the server deleted (only on the owner's word).
# Crash bytes never go into the pack: logs are scanned for the Go fuzzer's saved-input marker and those lines are dropped.
source "$(dirname "$0")/env.sh"
pack="$MD_ROOT/results/md-$MD_RUN.tgz"
for f in $(grep -rl 'testdata/fuzz' "$MD_RES" 2>/dev/null || true); do
  grep -v 'testdata/fuzz' "$f" > "$f.tmp" && mv "$f.tmp" "$f"
done
{ date -u; cat "$MD_RES/machine.txt" 2>/dev/null; } > "$MD_RES/README.txt"
( cd "$MD_RES" && find . -type f ! -name SHA256SUMS -print0 | xargs -0 sha256sum > SHA256SUMS )
tar -C "$MD_ROOT/results" -czf "$pack" "$MD_RUN"
sha256sum "$pack" | tee "$pack.sha256"
log "collect: $pack ready. Pull it with: scp <server>:$pack ."
echo "NEXT: pull the file, verify the sha256, and ASK THE OWNER before the server is deleted."
