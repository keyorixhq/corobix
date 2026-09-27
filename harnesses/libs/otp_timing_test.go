// Tier-3 follow-up to otp_fuzz_test.go (fuzz-corpus PR #6, branch
// libs-otp-totp-structural-fuzz): that pass fuzzed pquerna/otp TOTP validation
// at the "does code validation work correctly across time-skew" level
// (4,651,497 execs, 0 crashes) and landed two documented findings:
//
//  1. "REAL FINDING (not a panic, a silent-accept): base32.StdEncoding.
//     DecodeString("") succeeds ... totp.GenerateCode("", now) returns a
//     valid-shaped 6-digit code with a NIL error, not a rejection. ...
//     Not reachable from keyorix's real flow: BeginMFAEnrollment always
//     calls totp.Generate with SecretSize defaulting to 20 bytes before
//     anything is ever stored, and loadTOTPSecret propagates a decryption
//     error rather than an empty string. Flagged as a library-level gap
//     worth knowing about, not a live keyorix bug."
//  2. "the library itself performs no replay tracking" (totp.Validate/
//     ValidateCustom are pure functions of (code, secret, time); replay
//     protection in the real system comes entirely from keyorix's own
//     storage.MarkTOTPStepUsed, not from the library).
//
// Neither is escalated here: (1) requires an empty/unset secret to reach
// validation at all, and BeginMFAEnrollment (internal/core/mfa.go:60)
// unconditionally generates a real secret via totp.Generate before any
// storage write exists to read back; (2) is expected, documented behavior
// of a stateless validation function, not a gap in keyorix's own design,
// which layers stateful replay protection on top by construction
// (validateTOTPStep's caller invokes storage.MarkTOTPStepUsed -- see
// ActivateMFA/VerifyMFACredentials/requireReauth in mfa.go). Re-reading the
// exact source at keyorix's pinned v1.5.0 during this pass did not surface
// any new angle on either that would change that verdict.
//
// This file goes into the four areas the prior pass's scope (time-skew
// validation) did not cover: (A) whether the code-comparison itself is
// constant-time, at both the library layer and keyorix's own wrapper; (B)
// TOTP secret generation entropy at keyorix's real call site; (C) base32
// secret-decoding robustness against malformed input; (D) HOTP counter/
// window internals, IF keyorix uses HOTP anywhere (checked below: it does
// not).
//
// Zero network sockets anywhere in this file -- pure crypto/string/base32
// logic and in-process timing measurement, matching the "socket safety"
// constraint for this pass.
package libsfuzz

import (
	"crypto/subtle"
	"encoding/base32"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// ============================================================================
// (A) Constant-time comparison -- the headline question.
// ============================================================================
//
// Direct source reading at keyorix's exact pinned version
// (github.com/pquerna/otp v1.5.0, confirmed via keyorix's go.mod line 37,
// module cache at
// $GOPATH/pkg/mod/github.com/pquerna/otp@v1.5.0/hotp/hotp.go):
//
//   hotp/hotp.go:161 (inside ValidateCustom, which totp.ValidateCustom and
//   totp.Validate both funnel through via totp/totp.go:116):
//
//       if subtle.ConstantTimeCompare([]byte(otpstr), []byte(passcode)) == 1 {
//               return true, nil
//       }
//
//   crypto/subtle.ConstantTimeCompare is the standard library's constant-time
//   byte-slice comparison. This is the ONLY code-vs-passcode comparison
//   anywhere in the library -- GenerateCodeCustom never compares, and
//   totp.ValidateCustom's Skew loop (totp/totp.go:115-128) just calls
//   hotp.ValidateCustom once per candidate counter, doing no comparison of
//   its own.
//
// Separately, keyorix's OWN wrapper (internal/core/mfa.go:417-433,
// validateTOTPStep) does NOT call totp.Validate/ValidateCustom at all -- it
// calls the lower-level totp.GenerateCodeCustom itself (to learn which of
// the {0,-1,+1} steps matched, for anti-replay bookkeeping) and performs its
// OWN independent comparison:
//
//   internal/core/mfa.go:428:
//       if err == nil && subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
//
// So there are exactly two code-vs-passcode comparisons reachable from
// keyorix's real MFA flow -- the library's internal one (unreachable from
// keyorix's flow, since keyorix never calls totp.Validate/ValidateCustom in
// mfa.go) and keyorix's own -- and BOTH use crypto/subtle.ConstantTimeCompare.
// There is no naive `==`/strings.Compare anywhere on this path. This is
// re-confirmed (not just repeated) from the prior pass by reading the actual
// pinned source directly in this pass, at the file:line granularity above.
//
// TestOTPComparisonTimingMeasurement below adds an empirical corroboration,
// with an explicit positive control, per the honesty requirement that a
// timing measurement alone (especially on a shared/virtualized dev machine)
// must not be overclaimed as definitive proof either way -- the source
// reading above is the load-bearing evidence; the timing run is
// corroboration, not the primary claim.

// naiveCompareEarlyExit is NOT used anywhere in pquerna/otp v1.5.0 or in
// keyorix (confirmed above by reading every comparison site on the real
// path). It exists here ONLY as a timing positive control: a byte-by-byte
// comparison with an early return on the first mismatch is the textbook
// naive comparison pattern real-world TOTP/password implementations have
// historically shipped by accident. If this measurement methodology cannot
// detect naiveCompareEarlyExit's well-known timing gradient, it has no
// power to say anything meaningful about subtle.ConstantTimeCompare either
// -- that's the point of running it side by side with the real function
// instead of trusting the "constant-time" name alone.
func naiveCompareEarlyExit(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// medianOpNanos runs cmp(a, b) `reps` times back-to-back per round, for
// `rounds` independent rounds, and returns the median of the rounds'
// per-call average durations (nanoseconds). Repeating in rounds and taking
// a median (rather than one giant batch and a mean) blunts the effect of a
// single transient scheduling hiccup without pretending this machine is an
// isolated timing-attack lab rig.
func medianOpNanos(cmp func(a, b []byte) bool, a, b []byte, reps, rounds int) float64 {
	durations := make([]float64, rounds)
	var sink bool
	for r := 0; r < rounds; r++ {
		start := time.Now()
		for i := 0; i < reps; i++ {
			sink = cmp(a, b)
		}
		durations[r] = float64(time.Since(start).Nanoseconds()) / float64(reps)
	}
	if sink {
		// never true for our mismatch cases; keeps the compiler from
		// eliminating the loop body as dead code for those cases.
	}
	sort.Float64s(durations)
	return durations[len(durations)/2]
}

// TestOTPComparisonTimingMeasurement empirically corroborates (does not
// independently establish -- see the source-reading doc comment above) the
// constant-time claim. Methodology: 6-byte candidates differing from a fixed
// base at byte 0 ("early" mismatch), byte 3 ("middle"), byte 5 ("late" /
// only the last byte differs), or not at all ("full match" -- the worst case
// for a naive early-exit comparator, since it must inspect every byte).
// 2,000,000 reps/round x 9 rounds, median-of-medians, per position, per
// comparator. Run on a single shared macOS development machine -- not a
// dedicated, isolated benchmarking host -- so treat the numbers as
// indicative, not as a rigorous side-channel measurement; the positive
// control below is what makes the exercise meaningful at all.
func TestOTPComparisonTimingMeasurement(t *testing.T) {
	if testing.Short() {
		t.Skip("timing measurement is deliberately slow (36M+ comparisons); skipped under -short")
	}

	base := []byte("123456")
	mkCandidate := func(pos int) []byte {
		c := append([]byte(nil), base...)
		if pos >= 0 {
			// Flip that single digit; still a plausible 6-digit code shape.
			c[pos] = '0' + (c[pos]-'0'+1)%10
		}
		return c
	}

	positions := []struct {
		name string
		pos  int // -1 = identical (full match)
	}{
		{"mismatch_first_byte", 0},
		{"mismatch_middle_byte", 3},
		{"mismatch_last_byte", 5},
		{"full_match", -1},
	}

	const reps = 2_000_000
	const rounds = 9

	naiveFn := func(a, b []byte) bool { return naiveCompareEarlyExit(a, b) }
	subtleFn := func(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

	naiveNanos := map[string]float64{}
	subtleNanos := map[string]float64{}

	for _, p := range positions {
		candidate := mkCandidate(p.pos)
		wantMatch := p.pos == -1

		// Hard-checked correctness (not timing-based): both comparators must
		// agree with each other and with the intended shape on every case,
		// or the timing numbers below would be measuring nothing meaningful.
		if got := naiveCompareEarlyExit(base, candidate); got != wantMatch {
			t.Fatalf("naiveCompareEarlyExit(%s): got %v, want %v", p.name, got, wantMatch)
		}
		if got := subtle.ConstantTimeCompare(base, candidate) == 1; got != wantMatch {
			t.Fatalf("subtle.ConstantTimeCompare(%s): got %v, want %v", p.name, got, wantMatch)
		}

		naiveNanos[p.name] = medianOpNanos(naiveFn, base, candidate, reps, rounds)
		subtleNanos[p.name] = medianOpNanos(subtleFn, base, candidate, reps, rounds)
	}

	t.Logf("methodology: %d reps/round x %d rounds, median-of-medians reported per position; "+
		"single shared, non-isolated dev machine -- indicative, not a rigorous side-channel lab measurement", reps, rounds)
	for _, p := range positions {
		t.Logf("naiveCompareEarlyExit   %-20s: %.3f ns/op", p.name, naiveNanos[p.name])
	}
	for _, p := range positions {
		t.Logf("subtle.ConstantTimeCompare %-17s: %.3f ns/op", p.name, subtleNanos[p.name])
	}

	// Positive control: naiveCompareEarlyExit is EXPECTED to be measurably
	// faster when the mismatch is at byte 0 (1 byte inspected before
	// returning) than on a full match (all 6 bytes inspected) -- well-known,
	// unsurprising computer-architecture behavior, not a novel claim. This
	// is logged, not t.Fatal'd: a timing measurement can flake on a noisy
	// shared machine, and a flaky hard-fail here would say nothing true
	// about subtle.ConstantTimeCompare's own behavior either way. Read the
	// logged numbers rather than trusting a single pass/fail bit.
	controlHolds := naiveNanos["mismatch_first_byte"] < naiveNanos["full_match"]
	t.Logf("positive control (naive: early-mismatch faster than full-match) holds=%v (%.3f ns vs %.3f ns)",
		controlHolds, naiveNanos["mismatch_first_byte"], naiveNanos["full_match"])
	if !controlHolds {
		t.Logf("WARNING: positive control did not hold on this run -- machine noise likely swamped the signal here; re-run before drawing any conclusion from these numbers")
	}

	// Descriptive spread for subtle.ConstantTimeCompare across the same
	// positions -- reported, not gated on, for the same reason: on a shared
	// machine a small spread here is consistent with EITHER "genuinely flat"
	// or "noise", and only the source-level fact (subtle.ConstantTimeCompare
	// XORs every byte unconditionally, per the standard library's own
	// implementation and documented contract) is strong evidence by itself.
	minS, maxS := subtleNanos["mismatch_first_byte"], subtleNanos["mismatch_first_byte"]
	for _, v := range subtleNanos {
		if v < minS {
			minS = v
		}
		if v > maxS {
			maxS = v
		}
	}
	t.Logf("subtle.ConstantTimeCompare spread across positions: min=%.3fns max=%.3fns (%.1f%% of min) -- "+
		"expected to be noise-dominated, not position-correlated, given the source-level unconditional XOR-every-byte implementation",
		minS, maxS, 100*(maxS-minS)/minS)
}

// ============================================================================
// (B) Secret generation entropy at keyorix's REAL call site.
// ============================================================================
//
// keyorix's only secret-provisioning call site is internal/core/mfa.go:60,
// inside BeginMFAEnrollment:
//
//	key, err := totp.Generate(totp.GenerateOpts{Issuer: mfaIssuer, AccountName: user.Username})
//
// Exactly Issuer and AccountName are set; SecretSize, Secret, Digits,
// Algorithm, and Rand are all left zero-valued. Reading totp/totp.go's
// Generate (v1.5.0, lines 157-210):
//
//	if opts.SecretSize == 0 { opts.SecretSize = 20 }   // 160 bits
//	...
//	if opts.Rand == nil { opts.Rand = rand.Reader }     // crypto/rand.Reader
//	...
//	secret := make([]byte, opts.SecretSize)
//	_, err := io.ReadFull(opts.Rand, secret)
//
// (rand.Reader here is crypto/rand's package-level Reader -- totp/totp.go
// imports "crypto/rand", not "math/rand"; confirmed by reading the import
// block at totp/totp.go:26.)
//
// So keyorix's real call gets a 20-byte (160-bit) secret sourced from
// crypto/rand -- the RFC 6238 section 5.1 recommended TOTP secret length (it
// recommends a secret at least as long as the HMAC output, 160 bits for
// SHA-1), well above RFC 4226 section 4's 128-bit HOTP minimum. There is no
// SecretSize override anywhere in keyorix (grepped separately during this
// pass) that could regress this to hotp.Generate's weaker 10-byte/80-bit
// default (which keyorix does not call at all -- see part D).
func TestOTPSecretGenerationEntropy(t *testing.T) {
	const trials = 2000
	seen := make(map[string]bool, trials)
	for i := 0; i < trials; i++ {
		// Mirrors internal/core/mfa.go:60 exactly: only Issuer/AccountName set.
		key, err := totp.Generate(totp.GenerateOpts{Issuer: "Keyorix", AccountName: fmt.Sprintf("user%d@example.com", i)})
		if err != nil {
			t.Fatalf("totp.Generate (keyorix's real call shape): %v", err)
		}
		secretB32 := key.Secret()
		raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretB32)
		if err != nil {
			t.Fatalf("failed to decode generated secret as base32: %v", err)
		}
		if len(raw) != 20 {
			t.Fatalf("expected a 20-byte (160-bit) secret at keyorix's real call shape, got %d bytes", len(raw))
		}
		if seen[secretB32] {
			t.Fatalf("generated the SAME secret twice in %d trials -- crypto/rand should make this astronomically unlikely; investigate immediately if this ever fires", trials)
		}
		seen[secretB32] = true

		// Cheap non-degeneracy sanity check (not a rigorous randomness test):
		// a real crypto/rand draw should not produce an all-zero or
		// all-identical-byte secret.
		allSame := true
		for _, b := range raw {
			if b != raw[0] {
				allSame = false
				break
			}
		}
		if allSame {
			t.Fatalf("generated secret has all %d bytes identical (%#x) -- looks degenerate, not a crypto/rand draw", len(raw), raw[0])
		}
	}
}

// ============================================================================
// (C) Base32 secret decoding -- malformed input.
// ============================================================================
//
// Checked reachability first: grepping keyorix's real usage (internal/core/
// mfa.go) finds exactly ONE writer of the stored TOTP secret --
// storage.UpsertMFASecret at mfa.go:68, inside BeginMFAEnrollment, always
// with key.Secret() from a totp.Generate() call two lines above (mfa.go:60).
// There is no account-recovery/migration/admin-import code path anywhere in
// keyorix that decodes a USER-SUPPLIED base32 string into an MFA secret --
// the only base32 decode of a TOTP secret on any real keyorix path is of a
// string keyorix itself just generated and encoded. So this angle is
// deprioritized as a live-attacker-input surface, per the brief's own
// guidance ("if Keyorix never accepts a user-supplied secret, say so and
// deprioritize"). It is still tested below as defense-in-depth: even
// unreachable today, a panic in the library's base32 handling would be a
// latent landmine for any future code path (e.g. a hypothetical
// import-existing-secret feature) that started feeding it attacker bytes.
func TestOTPBase32MalformedSecretHandling(t *testing.T) {
	now := time.Now().UTC()
	cases := []string{
		"",
		"not-valid-base32!!!",
		"A",
		"========",
		strings.Repeat("A", 1<<20), // 1MB of valid-alphabet garbage
		"jbswy3dpehpk3pxp",         // lowercase; library uppercases internally
		"JBSWY3DPEHPK3PXP=",        // single trailing pad char
		"JBSWY3DPEHPK3PXP========", // full padding block
		"1234567890",               // digits are not in the base32 alphabet
		"JBSWY3DPEHPK3PXP\x00",     // embedded NUL
		" JBSWY3DPEHPK3PXP ",       // whitespace-padded (library TrimSpaces)
		"जबस्वी३द्पेह्प्क३प्क्सप", // non-ASCII
		"\xff\xfe\xfd", // raw invalid UTF-8 bytes
	}
	for _, secret := range cases {
		name := secret
		if len(name) > 24 {
			name = name[:24] + "...(truncated)"
		}
		t.Run(name, func(t *testing.T) {
			// Must never panic, whatever the outcome (error or success).
			_, _ = totp.GenerateCode(secret, now)
			_, _ = totp.ValidateCustom("123456", secret, now, totp.ValidateOpts{
				Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
			})
		})
	}
}

// FuzzOTPMalformedBase32Secret is the fuzz-target counterpart to the table
// test above, per the brief's request for "an actual fuzz target or
// deterministic test against malformed input" for base32 decoding. Not
// reachable from any real keyorix flow today (see the doc comment above),
// but exercises the library's base32-decode-then-HMAC path directly against
// arbitrary attacker-shaped strings, asserting only "never panics" -- the
// same invariant class as otp_fuzz_test.go's existing (e) checks, extended
// to feed the fuzzer bytes into the SECRET position instead of only the
// CODE position.
func FuzzOTPMalformedBase32Secret(f *testing.F) {
	now := time.Unix(1_700_000_000, 0).UTC()
	f.Add("")
	f.Add("not-valid-base32!!!")
	f.Add("jbswy3dpehpk3pxp")
	f.Add("JBSWY3DPEHPK3PXP========")
	f.Add("१२३४५६")
	f.Add(" JBSWY3DPEHPK3PXP ")
	f.Add("JBSWY3DPEHPK3PXP\x00")
	f.Fuzz(func(t *testing.T, secret string) {
		_, _ = totp.GenerateCode(secret, now)
		_, _ = totp.ValidateCustom("123456", secret, now, totp.ValidateOpts{
			Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
	})
}

// ============================================================================
// (D) HOTP counter/replay window internals.
// ============================================================================
//
// Checked, not skipped: `grep -rln "pquerna/otp/hotp"` across keyorix's real
// source AND its test files (internal/, server/), excluding stale
// .claude-worktrees checkouts of the same repo, returns ZERO hits. The only
// pquerna/otp imports anywhere in keyorix are "github.com/pquerna/otp" (for
// the Digits/Algorithm constants) and "github.com/pquerna/otp/totp"
// (internal/core/mfa.go and its tests). keyorix's second factor is TOTP
// only -- there is no HOTP-based counter/replay flow anywhere in the product
// for this angle to apply to. Verdict: not applicable, confirmed by
// exhaustive import grep rather than left untested.
