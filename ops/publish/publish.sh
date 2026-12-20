#!/usr/bin/env bash
# publish.sh — mirror the manifest paths of this repo to the public keyorixhq/corobix.
#   publish.sh --check          build the mirror tree, diff it against public main, print the stat; exit 1 if it differs
#   publish.sh --pr             same, then (only if the deny scan of ADDED lines is clean) push branch publish-<day> and open a PR in public
# Never pushes to public main. The PR is a proposal: Andrei merges it. Env: PUB_REPO (default keyorixhq/corobix), PUB_WORK.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
PUB_REPO=${PUB_REPO:-keyorixhq/corobix}; PUB_URL=${PUB_URL:-https://github.com/$PUB_REPO.git}
mode=${1:---check}; day=$(date -u +%F); W=${PUB_WORK:-$(mktemp -d)}
die() { echo "publish: $*" >&2; exit 1; }
git -C "$ROOT" diff --quiet HEAD -- . || die "working tree has uncommitted changes; publish from a clean checkout"
rm -rf "$W/mirror" "$W/pub"; mkdir -p "$W/mirror"
while IFS= read -r line; do
  line=${line%%#*}; line=$(echo "$line" | sed 's/[[:space:]]*$//; s/^[[:space:]]*//'); [ -z "$line" ] && continue
  case $line in '!'*) continue ;; esac
  src=${line%% =>*}; dst=${line##*=> }; [ "$src" = "$line" ] && dst=$src
  [ -e "$ROOT/$src" ] || die "manifest path missing: $src"
  mkdir -p "$W/mirror/$(dirname "$dst")"; cp -a "$ROOT/$src" "$W/mirror/$dst"
done < "$HERE/public.manifest"
# `!path` lines remove a path (file or directory) of the mirror again: private parts inside a published directory
while IFS= read -r line; do
  line=${line%%#*}; line=$(echo "$line" | sed 's/[[:space:]]*$//; s/^[[:space:]]*//')
  case $line in '!'*) rm -rf "${W:?}/mirror/${line#!}" ;; esac
done < "$HERE/public.manifest"
git clone -q --depth 1 "$PUB_URL" "$W/pub" || die "cannot clone $PUB_URL"
# make the clone's work tree equal to the mirror, leaving .git; engine/ is outside the manifest and stays as public has it
find "$W/pub" -mindepth 1 -maxdepth 1 ! -name .git ! -name engine -exec rm -rf {} +
cp -a "$W/mirror/." "$W/pub/"
git -C "$W/pub" add -A
if git -C "$W/pub" diff --cached --quiet; then echo "publish: public is identical to the mirror ($W)"; exit 0; fi
git -C "$W/pub" diff --cached --stat | tail -15
added=$(git -C "$W/pub" diff --cached -U0 | grep '^+' | grep -v '^+++' || true)
bad=$(printf '%s\n' "$added" | grep -nEf <(grep -v '^#' "$HERE/deny.patterns" | grep -v '^$') || true)
if [ -n "$bad" ]; then echo "publish: DENY — added lines match deny.patterns:" >&2; printf '%s\n' "$bad" | head -30 >&2; exit 3; fi
[ "$mode" = --pr ] || { echo "publish: differs from public (check mode, nothing pushed); work dir $W"; exit 1; }
b=publish-$day; git -C "$W/pub" checkout -q -b "$b" && git -C "$W/pub" commit -q -m "sync from the development repo ($(git -C "$ROOT" rev-parse --short HEAD))" || die "commit failed"
git -C "$W/pub" push -q origin "$b" || die "push failed"
gh pr create -R "$PUB_REPO" --base main --head "$b" --title "Sync from the development repo $day" --body "Mirror of the files listed in the manifest of the development repo at $(git -C "$ROOT" rev-parse --short HEAD). Deny scan of added lines: clean." || die "pr failed"
