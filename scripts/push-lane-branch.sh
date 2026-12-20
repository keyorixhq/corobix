#!/usr/bin/env bash
# push-lane-branch.sh — commit and push the library-fuzzing lane after every campaign
# chunk, so a session that dies never takes its targets with it.
#
#   scripts/push-lane-branch.sh "<what this chunk added>"
#   DRY_RUN=1 scripts/push-lane-branch.sh "<msg>"      # log what would happen, change nothing
#
# What it does, in order (every step is logged to stderr and .scratch/push-lane.log):
#   1. refuses to run on main/master or a detached HEAD;
#   2. stages ONLY the lane paths (targets/libs-total, targets/libs, targets/libs-extra,
#      resguard, scripts, README.md, docs) by explicit path, never `git add -A`;
#   3. refuses when a staged path is under testdata/fuzz/ — that is where the Go fuzzer
#      writes crash inputs, and crash bytes are never stored in this repo (path and
#      sha256 go into the private report instead);
#   4. commits with -s (DCO) when something is staged, otherwise logs a skip;
#   5. refuses when any commit message ahead of origin/main carries an AI-attribution line;
#   6. pushes with kpush (run this script standalone, kpush takes 1-6 min).
#
# Exit: 0 pushed or nothing to do · 1 refused · 2 usage.
set -u
dry="${DRY_RUN:-0}"
msg="${1:-}"
log=".scratch/push-lane.log"
mkdir -p .scratch

say() { local l; l="$(date -u +%FT%TZ) push-lane: $*"; printf '%s\n' "$l" >&2; printf '%s\n' "$l" >>"$log"; }
die() { say "REFUSED: $*"; exit 1; }

[ -n "$msg" ] || { say "usage: $0 \"<commit message>\""; exit 2; }
branch="$(git rev-parse --abbrev-ref HEAD)"
case "$branch" in main | master | HEAD) die "on '$branch'; use a lane branch" ;; esac
say "branch=$branch dry_run=$dry"

paths=(targets/libs-total targets/libs targets/libs-extra resguard scripts README.md docs)
existing=()
for p in "${paths[@]}"; do
	if [ -e "$p" ]; then existing+=("$p"); else say "skip: $p does not exist"; fi
done

if [ "$dry" = 1 ]; then
	say "would stage: ${existing[*]}"
else
	git add -- "${existing[@]}" || die "git add failed"
fi

if git diff --cached --name-only | grep -q '/testdata/fuzz/'; then
	git diff --cached --name-only | grep '/testdata/fuzz/' | while read -r f; do
		say "staged crash-corpus path: $f (sha256 $(shasum -a 256 "$f" | cut -d' ' -f1))"
	done
	[ "$dry" = 1 ] || git reset -q -- .
	die "testdata/fuzz paths are staged; remove them and record path+sha256 in the private report"
fi

if git diff --cached --quiet; then
	say "skip commit: nothing staged"
elif [ "$dry" = 1 ]; then
	say "would commit -s: $msg"
else
	git commit -s -q -m "$msg" || die "commit failed"
	say "committed: $(git log -1 --format=%h)"
fi

if git log origin/main..HEAD --format=%B | grep -iE 'co-authored-by: *claude|claude-session|generated with|claude.ai/code'; then
	die "AI attribution found in commit messages ahead of origin/main; rewrite them before pushing"
fi
say "attribution check clean"

if [ "$dry" = 1 ]; then
	say "would run: kpush $branch"
	exit 0
fi
say "pushing with kpush $branch"
if kpush "$branch"; then say "pushed $branch"; else die "kpush failed"; fi
