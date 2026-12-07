#!/usr/bin/env bash
# Regenerate corobix/STATS.md from the private findings registry and push it.
# Safe to run anytime: no-ops cleanly if nothing changed.
set -euo pipefail

REGISTRY_DIR="$HOME/proj/fuzz-corpus/registry"
COROBIX_DIR="$HOME/proj/corobix"

echo "==> Regenerating STATS.md from the findings registry..."
cd "$REGISTRY_DIR"
python3 gen_public_stats.py

cd "$COROBIX_DIR"
if git diff --quiet -- STATS.md && git diff --cached --quiet -- STATS.md; then
  echo "==> No changes to STATS.md — nothing to commit."
  exit 0
fi

echo "==> Changes detected, committing and pushing..."
git add STATS.md
git commit -m "docs: refresh findings stats ($(date +%Y-%m-%d))"
git push origin main

echo "==> Done. STATS.md updated and pushed to corobix/main."
