#!/usr/bin/env bash
# validate.sh <candidate> [more candidates]
# Validity proof, native `go test` replay only (seconds, no fuzzing, offline):
#   V0  the reproducer is not part of the vulnerable tree's starting corpus (git + sha256)
#   V1  starting corpus (f.Add seeds + testdata) PASSES on the vulnerable tree
#   V2  the reproducer makes the target FAIL on the vulnerable tree, with the expected failure class
#   V3  the same reproducer PASSES on the fixed commit
#   V4  starting corpus PASSES on the fixed tree
# Output carries commands, exit codes and sha256 only: failing-input bytes are never printed
# (engine output goes to $PILOT_HOME/validity/<cand>/*.log).
# Exit status is non-zero if any step does not behave as stated.
set -euo pipefail
LOG_TAG=validate
# shellcheck source=lib/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
go_env

cands=("$@")
[ "${#cands[@]}" -gt 0 ] || mapfile -t cands < <(list_candidates)
cache="$KEYORIX_CACHE"
overall=0

say() { printf '%s\n' "$*"; }

for cand in "${cands[@]}"; do
	load_candidate "$cand"
	vdir="$PILOT_HOME/validity/$cand"
	mkdir -p "$vdir"
	say "== $cand  ($FUZZ_PKG $FUZZ_TARGET)"
	say "vulnerable=$VULN_COMMIT fixed=$FIXED_COMMIT go=$(go env GOVERSION)"
	fail=0

	# V0 ---------------------------------------------------------------------
	if [ "$REPRO_KIND" = file ]; then
		if git -C "$cache" cat-file -e "$VULN_COMMIT:$REPRO_GIT_PATH" 2>/dev/null; then
			say "V0 FAIL: $REPRO_GIT_PATH exists at the vulnerable commit"
			fail=1
		else
			say "V0 ok: $REPRO_GIT_PATH is absent at $VULN_COMMIT (added by $REPRO_GIT_COMMIT)"
		fi
		blob_sha="$(git -C "$cache" show "$REPRO_GIT_COMMIT:$REPRO_GIT_PATH" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1)"
		if [ "$blob_sha" = "$REPRO_SHA256" ]; then
			say "V0 ok: reproducer sha256 $REPRO_SHA256 matches the pinned value"
		else
			say "V0 FAIL: reproducer sha256 is $blob_sha, pinned $REPRO_SHA256"
			fail=1
		fi
	else
		say "V0 ok: no saved reproducer exists for this candidate; probe is $REPRO_TEST (code in $OVERLAY_DIR, rebuilt per run)"
	fi

	for variant in vulnerable fixed; do
		src="$(tree_dir "$cand" "$variant")"
		[ -d "$src" ] || die "$src missing: run setup-worktrees.sh $cand first"
		work="$PILOT_HOME/validity/$cand/$variant"
		if [ ! -d "$work" ]; then cp -R "$src" "$work"; fi
		pkgdir="$work/${FUZZ_PKG#./}"
		bin="$vdir/$variant.test"
		(cd "$work" && go test -c -o "$bin" "$FUZZ_PKG") >"$vdir/$variant.build.log" 2>&1 ||
			die "$cand/$variant: test binary does not build (see $vdir/$variant.build.log)"
		corpus="$pkgdir/testdata/fuzz/$FUZZ_TARGET"
		rm -f "$corpus/$(basename "${REPRO_GIT_PATH:-none}")" 2>/dev/null || true

		# seeds-only run (V1 / V4)
		step=V1
		[ "$variant" = fixed ] && step=V4
		set +e
		(cd "$pkgdir" && "$bin" -test.run "^${FUZZ_TARGET}\$") >"$vdir/$variant.seeds.log" 2>&1
		rc=$?
		set -e
		if [ "$rc" -eq 0 ]; then
			say "$step ok: $variant tree, starting corpus passes   [cd ${FUZZ_PKG#./} && $variant.test -test.run '^${FUZZ_TARGET}\$'] exit=0"
		else
			say "$step FAIL: $variant tree, starting corpus exits $rc (log: $vdir/$variant.seeds.log)"
			fail=1
		fi

		# reproducer run (V2 / V3)
		step=V2
		[ "$variant" = fixed ] && step=V3
		if [ "$REPRO_KIND" = file ]; then
			mkdir -p "$corpus"
			git -C "$cache" show "$REPRO_GIT_COMMIT:$REPRO_GIT_PATH" >"$corpus/$(basename "$REPRO_GIT_PATH")"
			[ "$(sha256_of "$corpus/$(basename "$REPRO_GIT_PATH")")" = "$REPRO_SHA256" ] || die "reproducer hash mismatch after extraction"
			runre="^${FUZZ_TARGET}\$"
			desc="reproducer sha256 ${REPRO_SHA256:0:16}.. placed in testdata/fuzz/$FUZZ_TARGET"
		else
			runre="^${REPRO_TEST}\$"
			desc="probe $REPRO_TEST"
		fi
		set +e
		(cd "$pkgdir" && "$bin" -test.run "$runre") >"$vdir/$variant.repro.log" 2>&1
		rc=$?
		set -e
		if [ "$REPRO_KIND" = file ]; then
			# a Go corpus file must never stay in the pinned trees' copies for the next run
			rm -f "$corpus/$(basename "$REPRO_GIT_PATH")"
		fi
		matched=no
		grep -Eq "$EXPECT_RE" "$vdir/$variant.repro.log" && matched=yes
		cmd="[cd ${FUZZ_PKG#./} && $variant.test -test.run '$runre'] exit=$rc expected-failure-class-in-log=$matched"
		if [ "$variant" = vulnerable ]; then
			if [ "$rc" -ne 0 ] && [ "$matched" = yes ]; then
				say "$step ok: vulnerable tree, $desc FAILS   $cmd"
			else
				say "$step FAIL: vulnerable tree, $desc did not fail as expected   $cmd"
				fail=1
			fi
		else
			if [ "$rc" -eq 0 ]; then
				say "$step ok: fixed tree, $desc PASSES   $cmd"
			else
				say "$step FAIL: fixed tree, $desc fails   $cmd (log: $vdir/$variant.repro.log)"
				fail=1
			fi
		fi
	done
	if [ "$fail" -eq 0 ]; then say "RESULT $cand: VALID"; else say "RESULT $cand: INVALID"; overall=1; fi
	say
done
exit "$overall"
