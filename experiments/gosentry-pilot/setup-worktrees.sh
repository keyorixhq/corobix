#!/usr/bin/env bash
# setup-worktrees.sh [candidate ...]
# The ONLY script that uses the network: clones keyorix once, checks out each pinned
# commit (vulnerable = fix parent, fixed = fix commit), applies the harness overlay,
# downloads the Go modules and proves the result compiles OFFLINE.
# Everything later (validate.sh, rediscover.sh, run-matrix.sh) runs with GOPROXY=off.
set -euo pipefail
LOG_TAG=setup
# shellcheck source=lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

cands=("$@")
[ "${#cands[@]}" -gt 0 ] || mapfile -t cands < <(list_candidates)

command -v go >/dev/null || die "go not on PATH"
have="$(go env GOVERSION)"
[ "$have" = "$PINNED_GO_VERSION" ] || [ "${ALLOW_GO_MISMATCH:-0}" = 1 ] ||
	die "go is $have, pinned toolchain is $PINNED_GO_VERSION (set ALLOW_GO_MISMATCH=1 to override and record it)"

mkdir -p "$PILOT_HOME/trees" "$PILOT_HOME/runs" "$PILOT_HOME/results" "$PILOT_HOME/quarantine"
cache="$KEYORIX_CACHE"
if [ -d "$cache/.git" ]; then
	if [ "${SETUP_NO_FETCH:-0}" = 1 ]; then
		log "using $cache as is (SETUP_NO_FETCH=1)"
	else
		log "updating $cache (network)"
		git -C "$cache" fetch --quiet origin
	fi
else
	log "cloning $KEYORIX_URL into $cache (network, one time)"
	git clone --quiet "$KEYORIX_URL" "$cache"
fi

for cand in "${cands[@]}"; do
	load_candidate "$cand"
	for variant in vulnerable fixed; do
		if [ "$variant" = vulnerable ]; then want="$VULN_COMMIT"; else want="$FIXED_COMMIT"; fi
		git -C "$cache" cat-file -e "$want^{commit}" || die "$cand: commit $want not in clone"
		dest="$(tree_dir "$cand" "$variant")"
		if [ -e "$dest" ]; then
			log "$cand/$variant: $dest exists, verifying only"
		else
			# An export (git archive) of the pinned commit, not a clone: no .git to copy per run,
			# and the commit is recorded in .pilot-commit and re-checked by every script.
			mkdir -p "$dest"
			git -C "$cache" archive "$want" -- . ":(exclude).claude" | tar -x -C "$dest"
			printf '%s\n' "$want" >"$dest/.pilot-commit"
			log "$cand/$variant: exported $want"
		fi
		got="$(tree_commit "$dest")"
		[ "$got" = "$want" ] || die "$cand/$variant: tree is at $got, pinned $want"
		overlay_apply "$cand" "$dest"
		(
			cd "$dest"
			GOTOOLCHAIN=local GOWORK=off GOFLAGS='' go mod download
		)
		log "$cand/$variant: modules downloaded"
		(
			cd "$dest"
			go_env
			go test -c -o "$PILOT_HOME/.warm.test" "$FUZZ_PKG"
		)
		log "$cand/$variant: offline compile OK"
	done
done
rm -f "$PILOT_HOME/.warm.test"
log "setup done; no further network access is needed"
