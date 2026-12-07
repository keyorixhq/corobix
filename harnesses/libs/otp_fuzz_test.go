// Standalone fuzz + confirmation harness for github.com/pquerna/otp (+ /totp),
// pinned to the exact version keyorix's go.mod uses (v1.5.0). Mirrors
// fuzz_test.go's house style: one dependency graph below keyorix's own module,
// for libraries keyorix hands untrusted/attacker-adjacent bytes.
//
// Real call site: internal/core/mfa.go's validateTOTPStep. keyorix does NOT call
// totp.Validate or totp.ValidateCustom directly — it calls the lower-level
// totp.GenerateCodeCustom itself, in a hand-rolled loop over deltas {0, -1, 1}
// (each call passing ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix,
// Algorithm: otp.AlgorithmSHA1}), comparing the result against the submitted code
// with its OWN crypto/subtle.ConstantTimeCompare call, so it can identify and
// return WHICH time-step matched (for anti-replay bookkeeping via
// storage.MarkTOTPStepUsed) — something totp.Validate's plain bool return cannot
// do. keyorixValidateTOTPStep below is a byte-for-byte mirror of that logic (this
// harness cannot import internal/core directly: separate module, deliberately,
// same reason every other target in this file is standalone).
//
// This lets the fuzz target run a genuine DIFFERENTIAL check: does keyorix's
// hand-rolled ±1-step loop ever disagree with the library's own documented
// Skew:1 default (totp.ValidateCustom with Skew=1 walks exactly the same three
// counters: counter, counter+1, counter-1 — see totp.go's ValidateCustom)? A
// disagreement would mean keyorix's window is either wider (a bypass: codes valid
// further from "now" than intended) or narrower (spurious lockouts) than the
// library's own reference implementation.
package libsfuzz

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// keyorixValidateTOTPStep is internal/core/mfa.go's validateTOTPStep, copied
// verbatim (modulo the receiver/now-source, since c.now() is a KeyorixCore
// method) so this standalone module can differentially fuzz it against the
// library's own totp.ValidateCustom without importing the main module.
func keyorixValidateTOTPStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if code == "" {
		return 0, false
	}
	for _, delta := range []int64{0, -1, 1} {
		t := now.Add(time.Duration(delta*30) * time.Second)
		expected, err := totp.GenerateCodeCustom(secret, t, totp.ValidateOpts{
			Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		if err == nil && subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return t.Unix() / 30, true
		}
	}
	return 0, false
}

// fuzzTOTPSecret is a real, randomly generated base32 secret shared by every
// case in this file (generation itself is exercised separately by
// TestTOTPPositiveControl / TestTOTPGenerateEmptyAndMalformedSecrets below).
var fuzzTOTPSecret = mustGenerateB32Secret(20)

func mustGenerateB32Secret(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func stepDelta(now, other time.Time) int64 {
	return other.Unix()/30 - now.Unix()/30
}

// ---- pquerna/otp/totp: RFC 6238 TOTP verification, keyorix's MFA second factor.
func FuzzTOTPValidateWindow(f *testing.F) {
	// Fixed anchor so seed-generated codes are deterministic across runs.
	base := time.Unix(1_700_000_000, 0).UTC()
	for _, delta := range []int64{-4, -3, -2, -1, 0, 1, 2, 3, 4} {
		code, err := totp.GenerateCode(fuzzTOTPSecret, base.Add(time.Duration(delta*30)*time.Second))
		if err != nil {
			f.Fatalf("seed generation failed: %v", err)
		}
		f.Add(code, delta*30)
	}
	// Malformed/edge-shape seeds: empty, wrong length (short/long), non-digit,
	// whitespace-padded, and a zero-padded low-value code (TOTP codes are
	// zero-padded — "007" is a materially different string from "7" or "0007").
	f.Add("", int64(0))
	f.Add("000000", int64(0))
	f.Add("0000000", int64(0))
	f.Add("00000", int64(0))
	f.Add("abcdef", int64(0))
	f.Add("007", int64(0))
	f.Add("7", int64(0))
	f.Add("0007", int64(0))
	f.Add(" 123456 ", int64(0))
	f.Add("123456\x00", int64(0))
	f.Add("१२३४५६", int64(0)) // non-ASCII digit-look-alikes

	f.Fuzz(func(t *testing.T, code string, offsetSeconds int64) {
		// Bound the offset so we're mapping the skew boundary, not hunting
		// time.Unix/int64 overflow behavior (a distinct, uninteresting crash
		// class already well-trodden ground for time.Time arithmetic).
		if offsetSeconds > 1<<24 || offsetSeconds < -(1<<24) {
			t.Skip()
		}
		now := base
		genAt := now.Add(time.Duration(offsetSeconds) * time.Second)

		// --- (e) no panic across every entry point keyorix's logic (transitively)
		// exercises, for ANY code shape: empty, too long, too short, non-digit,
		// non-ASCII, NUL bytes, whitespace.
		_ = totp.Validate(code, fuzzTOTPSecret)
		libRV, _ := totp.ValidateCustom(code, fuzzTOTPSecret, now, totp.ValidateOpts{
			Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		_, keyorixRV := keyorixValidateTOTPStep(fuzzTOTPSecret, code, now)

		// --- (a) differential invariant: keyorix's hand-rolled ±1-step loop must
		// never disagree with the library's own documented Skew:1 default.
		if libRV != keyorixRV {
			t.Fatalf("keyorix/library validator disagreement: code=%q offsetSeconds=%d lib(Skew=1)=%v keyorix(deltas{0,-1,1})=%v",
				code, offsetSeconds, libRV, keyorixRV)
		}

		// --- (a) boundary invariant: a code that is genuinely correct for genAt
		// must NEVER validate against `now` once genAt is more than 1 period away
		// from now (the concrete "is the accepted window wider than intended"
		// check) — for either validator.
		if genuineCode, err := totp.GenerateCode(fuzzTOTPSecret, genAt); err == nil && genuineCode == code {
			periodsAway := stepDelta(now, genAt)
			if periodsAway > 1 || periodsAway < -1 {
				if libRV {
					t.Fatalf("library accepted a code %d periods away from now (offsetSeconds=%d) — Skew:1 window wider than intended ±1 period", periodsAway, offsetSeconds)
				}
				if keyorixRV {
					t.Fatalf("keyorix validator accepted a code %d periods away from now (offsetSeconds=%d) — hand-rolled window wider than intended ±1 period", periodsAway, offsetSeconds)
				}
			}
		}
	})
}

// ---- Positive control: a genuinely generated code, at "now", under keyorix's
// exact configuration, validates.
func TestTOTPPositiveControl(t *testing.T) {
	secret := mustGenerateB32Secret(20)
	now := time.Now().UTC()
	code, err := totp.GenerateCode(secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if len(code) != 6 {
		t.Fatalf("expected a 6-digit code, got %q (len %d)", code, len(code))
	}
	step, ok := keyorixValidateTOTPStep(secret, code, now)
	if !ok {
		t.Fatalf("positive control FAILED: a genuinely generated code for `now` was rejected by keyorix's own validateTOTPStep logic")
	}
	if step != now.Unix()/30 {
		t.Fatalf("matched step %d != expected current step %d", step, now.Unix()/30)
	}
	// Cross-check against the library's own Validate() (Skew:1, its documented
	// Google-Authenticator-compatible default) too.
	if !totp.Validate(code, secret) {
		t.Fatalf("positive control FAILED: library's own totp.Validate rejected a genuinely generated current code")
	}
}

// ---- (b) Replay: does the bare library protect against the SAME valid code
// being accepted twice within its validity window? Answer: no — Validate/
// ValidateCustom are pure functions of (code, secret, time); they carry no
// state and cannot know a code was already consumed. Demonstrated concretely.
func TestTOTPLibraryHasNoReplayProtection(t *testing.T) {
	secret := mustGenerateB32Secret(20)
	now := time.Now().UTC()
	code, err := totp.GenerateCode(secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	first := totp.Validate(code, secret)
	second := totp.Validate(code, secret) // identical code, same process, no delay
	if !first || !second {
		t.Fatalf("expected both calls to accept the same code (demonstrating the library itself performs no replay tracking); got first=%v second=%v", first, second)
	}
	// keyorix's OWN validateTOTPStep is equally stateless in isolation — replay
	// protection in the real system comes from the CALLER additionally invoking
	// storage.MarkTOTPStepUsed(ctx, userID, step) (see internal/core/mfa.go,
	// VerifyMFACredentials/ActivateMFA/requireReauth), which atomically records
	// the matched step and rejects a second use of the same step. That call is
	// outside what this standalone module can exercise (it needs live storage),
	// so this test demonstrates only the library half: validateTOTPStep alone,
	// called twice, also accepts the same code twice.
	step1, ok1 := keyorixValidateTOTPStep(secret, code, now)
	step2, ok2 := keyorixValidateTOTPStep(secret, code, now)
	if !ok1 || !ok2 || step1 != step2 {
		t.Fatalf("expected keyorix's bare validation logic (without the caller's MarkTOTPStepUsed layer) to also accept the same code twice; got ok1=%v ok2=%v step1=%d step2=%d", ok1, ok2, step1, step2)
	}
}

// ---- (e) Malformed/empty secret and code handling: confirm error, not panic.
func TestTOTPGenerateEmptyAndMalformedSecrets(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name   string
		secret string
	}{
		{"empty", ""},
		{"not-base32", "not-valid-base32!!!"},
		{"single-char", "A"},
		{"lowercase", strings.ToLower(mustGenerateB32Secret(20))}, // library uppercases internally; documented as tolerated
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Must never panic, regardless of outcome.
			code, err := totp.GenerateCode(c.secret, now)
			switch c.name {
			case "empty":
				// REAL FINDING (not a panic, a silent-accept): base32.StdEncoding.
				// DecodeString("") succeeds (decodes to a zero-length byte slice, no
				// error — base32 has no length-must-be->0 rule), and hmac.New accepts
				// a zero-length key without complaint, so totp.GenerateCode("", now)
				// returns a valid-shaped 6-digit code with a NIL error, not a
				// rejection. Confirmed here (this sub-test fails loudly if that ever
				// changes upstream, which is the point of asserting it rather than
				// just noting it in a comment).
				if err != nil {
					t.Fatalf("expected v1.5.0's documented-by-behavior empty-secret acceptance (nil error), got err=%v — library behavior changed, re-check the finding", err)
				}
				if len(code) != 6 {
					t.Fatalf("expected a 6-digit code for the empty-secret case, got %q", code)
				}
				// Not reachable from keyorix's real flow: BeginMFAEnrollment always
				// calls totp.Generate with SecretSize defaulting to 20 bytes before
				// anything is ever stored, and loadTOTPSecret propagates a decryption
				// error rather than an empty string. Flagged as a library-level gap
				// worth knowing about, not a live keyorix bug.
			case "not-base32":
				if err == nil {
					t.Fatalf("expected an error for non-base32 secret %q, got none", c.secret)
				}
			}
			// ValidateCustom must likewise never panic, whatever the secret is.
			_, _ = totp.ValidateCustom("123456", c.secret, now, totp.ValidateOpts{
				Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
			})
			// keyorix's own loop must not panic either.
			_, _ = keyorixValidateTOTPStep(c.secret, "123456", now)
		})
	}
}

// ---- (d) Algorithm/digit confusion: confirm ValidateOpts are NOT derived from
// the code or secret string itself — an attacker supplying an arbitrary code
// cannot cause a different hash algorithm or digit count to be used than the one
// the caller hard-codes. This is a source-reading confirmation, not a fuzz
// finding: totp.ValidateCustom/GenerateCodeCustom take Algorithm/Digits/Period
// only from the ValidateOpts struct the CALLER constructs (see totp.go); nothing
// in the passcode or secret string is parsed to select them. keyorix's mfa.go
// hard-codes otp.AlgorithmSHA1/otp.DigitsSix/Period:30 as untyped Go constants at
// every call site (ActivateMFA via validateTOTPStep, VerifyMFACredentials,
// requireReauth) — there is no code path where a per-user or per-request value
// reaches these fields. Encoded as a compile-time-shaped assertion: constructing
// ValidateOpts from attacker-influenced fields is simply not something the
// call sites in mfa.go do, verified by inspection of internal/core/mfa.go lines
// 417-433 (validateTOTPStep) during this review.
func TestTOTPAlgorithmDigitsAreCallerFixed(t *testing.T) {
	secret := mustGenerateB32Secret(20)
	now := time.Now().UTC()
	sha1Code, _ := totp.GenerateCodeCustom(secret, now, totp.ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	sha256Code, _ := totp.GenerateCodeCustom(secret, now, totp.ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA256})
	if sha1Code == sha256Code {
		t.Skip("astronomically unlikely collision between SHA1/SHA256-derived 6-digit codes; not a meaningful signal either way")
	}
	// A code correct under SHA256 must NOT validate against keyorix's
	// SHA1-hard-coded loop, proving keyorix's fixed Algorithm choice is not
	// influenced by anything attacker-controlled.
	if _, ok := keyorixValidateTOTPStep(secret, sha256Code, now); ok {
		t.Fatalf("keyorix's SHA1-hard-coded validator accepted a SHA256-derived code — algorithm confusion")
	}
	if _, ok := keyorixValidateTOTPStep(secret, sha1Code, now); !ok {
		t.Fatalf("keyorix's SHA1-hard-coded validator rejected the correct SHA1-derived code")
	}
}
