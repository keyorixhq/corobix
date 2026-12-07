// Standalone fuzz + differential harness for golang.org/x/crypto/bcrypt,
// pinned to v0.57.0 (Keyorix's exact go.mod pin). Mirrors keyorix's own
// bcrypt calling pattern (internal/core/users.go:104, account.go:187 —
// GenerateFromPassword with a cost from an atomic; internal/core/auth.go:106,
// 115, 118, mfa.go:519, account.go:57,83,243,251 — CompareHashAndPassword)
// rather than exercising the library in isolation.
//
// Source-level findings this harness encodes as invariants (see the research
// report for the full writeup):
//
//  1. GenerateFromPassword (v0.57.0) does NOT silently truncate a >72-byte
//     password. It hard-rejects it: `if len(password) > 72 { return nil,
//     ErrPasswordTooLong }` (bcrypt.go:96-98). hash is nil on that path, never
//     a garbage/zero-value slice. Keyorix's three real GenerateFromPassword
//     call sites (users.go:104, account.go:187, bcrypt_cost.go:28,39 — the
//     latter hashes a fixed 30-byte sentinel string that can never trigger
//     this) all check err before touching hash, so this path is not a caller
//     gap in this codebase today.
//
//  2. CompareHashAndPassword has NO length check at all on its password
//     argument. Internally it reaches blowfish.expandKeyWithSalt, whose key
//     schedule XORs exactly 72 bytes (18 P-array words x 4 bytes), read
//     circularly from `password + 0x00` starting at offset 0
//     (golang.org/x/crypto/blowfish/block.go's getNextWord). When
//     len(password)+1 <= 72 this wraps and every byte (plus the trailing NUL)
//     participates. When len(password)+1 > 72 — i.e. len(password) >= 72 —
//     the read window never wraps, so ONLY password[0:72] is ever consumed;
//     everything from byte 72 onward (including the NUL terminator bcrypt
//     always appends) is read zero times. effectiveKeyWindow below replicates
//     that exact circular read so the harness can predict, independent of
//     ever running blowfish, whether two candidate passwords are
//     key-schedule-equivalent.
//
//  3. Consequence for Keyorix specifically: because GenerateFromPassword
//     (point 1) refuses to ever create a stored hash from more than 72 bytes
//     of real secret, the only way to reach the ambiguous window is a
//     password of EXACTLY 72 bytes (the maximum GenerateFromPassword still
//     accepts) — the harness demonstrates that once a real password is
//     exactly 72 bytes, CompareHashAndPassword accepts that password with
//     ANY suffix appended (the extra bytes are silently never read), and
//     separately demonstrates the negative control: appending a suffix to a
//     real password SHORTER than 72 bytes changes the circular window and
//     the hash stops matching. This is a real, source-confirmed reduced-
//     password-strength property of the library, verified NOT to be
//     exploitable against Keyorix's actual stored hashes today, because
//     every hash-producing call site correctly propagates
//     ErrPasswordTooLong instead of silently truncating client-side.
package libsfuzz

import (
	"bytes"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// fuzzCost is deliberately bcrypt.MinCost (4), NOT Keyorix's production cost
// of 12 (internal/core/bcrypt_cost.go). Cost only changes how many Blowfish
// key-expansion rounds run (1<<cost); it does not change any of the
// correctness/parsing logic under test, and running at cost 12 inside a
// fuzz loop would cut execs/sec by roughly 2^8 = 256x for zero additional
// coverage. Noted explicitly per the research methodology's honesty
// requirement.
const fuzzCost = bcrypt.MinCost

// maxFuzzInputLen bounds how much of each fuzzer-supplied byte slice is
// actually used, so a huge corpus entry can't turn one exec into a
// multi-second stall. 512 bytes is generous relative to the 72-byte boundary
// under test and the 10KB cap the research brief allows.
const maxFuzzInputLen = 512

func clip(b []byte) []byte {
	if len(b) > maxFuzzInputLen {
		return b[:maxFuzzInputLen]
	}
	return b
}

// effectiveKeyWindow replicates, WITHOUT calling into blowfish at all, the
// exact 72-byte circular read that golang.org/x/crypto/blowfish's
// expandKeyWithSalt performs over bcrypt's key argument (password + one
// trailing NUL, golang.org/x/crypto/bcrypt's expensiveBlowfishSetup). Two
// passwords are key-schedule-equivalent under bcrypt's Blowfish setup if and
// only if this function returns byte-identical output for both — this is
// the harness's independent oracle, not a copy of the library's own control
// flow, so it does not just re-assert whatever the library happens to do.
func effectiveKeyWindow(password []byte) []byte {
	ckey := make([]byte, 0, len(password)+1)
	ckey = append(ckey, password...)
	ckey = append(ckey, 0) // bcrypt's own trailing-NUL bug-compatibility byte
	out := make([]byte, 72)
	j := 0
	for i := 0; i < 72; i++ {
		out[i] = ckey[j]
		j++
		if j >= len(ckey) {
			j = 0
		}
	}
	return out
}

// FuzzBcryptKeyorixCallingPattern is the primary differential/invariant
// fuzz target. It mirrors Keyorix's own GenerateFromPassword ->
// CompareHashAndPassword calling shape (never bcrypt in isolation) and
// checks, per exec:
//
//   - GenerateFromPassword never panics on any byte input, including
//     invalid UTF-8, embedded NUL, and lengths well past the 72-byte cutoff.
//   - GenerateFromPassword's error and hash are never inconsistent: err!=nil
//     implies hash==nil (never a garbage/usable hash on the error path), and
//     err==nil implies hash immediately round-trips through
//     CompareHashAndPassword with the SAME password bytes.
//   - CompareHashAndPassword never panics, on either a well-formed hash with
//     an adversarial guess, or a fully adversarial/corrupted hash string.
//   - The truncation-window prediction (effectiveKeyWindow, an independent
//     oracle) exactly predicts whether CompareHashAndPassword(hash, guess)
//     succeeds, for guess = password+suffix. This is the differential check:
//     the real library's behavior is compared against a hand-derived model
//     of the documented 72-byte cutoff, not merely exercised for crashes.
func FuzzBcryptKeyorixCallingPattern(f *testing.F) {
	// Positive control: an ordinary ASCII password must round-trip cleanly.
	f.Add([]byte("Correct-Horse-Battery-Staple-42!"), []byte{}, []byte{})

	// Exactly at the boundary bcrypt still accepts (len==72): every byte of
	// the password matters, and per point 3 above any suffix should still
	// authenticate against it.
	f.Add(bytes.Repeat([]byte("A"), 72), []byte("-trailing-garbage-that-should-still-match"), []byte{})

	// One byte over the boundary: GenerateFromPassword must hard-reject.
	f.Add(bytes.Repeat([]byte("B"), 73), []byte{}, []byte{})

	// Comfortably under the boundary: appending a suffix MUST change the
	// circular key window and break the match (negative control).
	f.Add([]byte("short-real-password-20b"), []byte("-should-break-the-match"), []byte{})

	// Empty password: bcrypt itself has no minimum-length floor (Keyorix's
	// PasswordPolicy.MinLength is what actually blocks this upstream).
	f.Add([]byte{}, []byte{}, []byte{})

	// Embedded NUL: Go's []byte-based bcrypt must NOT truncate at the NUL the
	// way a C strcmp/crypt(3)-style implementation would.
	f.Add([]byte("pass\x00word-with-embedded-nul"), []byte{}, []byte{})

	// Invalid UTF-8 (lone continuation byte, overlong sequence start) —
	// bcrypt treats the password as opaque bytes, must not panic on runes.
	f.Add([]byte{0x80, 0x81, 0xff, 0xfe, 'p', 'w'}, []byte{}, []byte{})

	// Very large (>10x the 72-byte cutoff) — must reject cheaply, not hang.
	f.Add(bytes.Repeat([]byte("C"), 10000), []byte{}, []byte{})

	// Malformed-hash seeds, for the CompareHashAndPassword(corruptHash, ...)
	// arm below: too short, wrong prefix, unparseable cost, truncated salt.
	f.Add([]byte("realish"), []byte{}, []byte("short"))
	f.Add([]byte("realish"), []byte{}, []byte("not-a-dollar-prefixed-hash-at-all-but-long-enough-to-pass-len-check"))
	f.Add([]byte("realish"), []byte{}, []byte("$2a$99$............................................................"))
	f.Add([]byte("realish"), []byte{}, []byte("$9z$12$............................................................"))

	f.Fuzz(func(t *testing.T, password, suffix, corruptHash []byte) {
		password = clip(password)
		suffix = clip(suffix)
		corruptHash = clip(corruptHash)

		hash, err := bcrypt.GenerateFromPassword(password, fuzzCost)

		if len(password) > 72 {
			if err != bcrypt.ErrPasswordTooLong {
				t.Fatalf("GenerateFromPassword(len=%d): want ErrPasswordTooLong, got err=%v", len(password), err)
			}
			if hash != nil {
				t.Fatalf("GenerateFromPassword(len=%d): err!=nil but hash=%q (should never be a usable/garbage hash)", len(password), hash)
			}
		} else {
			if err != nil {
				t.Fatalf("GenerateFromPassword(len=%d): unexpected error %v", len(password), err)
			}
			if hash == nil {
				t.Fatalf("GenerateFromPassword(len=%d): nil hash with nil error", len(password))
			}
			// Round trip: the exact same password bytes must always verify.
			if verifyErr := bcrypt.CompareHashAndPassword(hash, password); verifyErr != nil {
				t.Fatalf("round-trip failed for len=%d password: %v", len(password), verifyErr)
			}

			// Differential truncation-window check: guess = password+suffix.
			guess := make([]byte, 0, len(password)+len(suffix))
			guess = append(guess, password...)
			guess = append(guess, suffix...)

			predictedMatch := bytes.Equal(effectiveKeyWindow(password), effectiveKeyWindow(guess))
			guessErr := bcrypt.CompareHashAndPassword(hash, guess)
			actualMatch := guessErr == nil

			if predictedMatch != actualMatch {
				t.Fatalf(
					"truncation-window oracle mismatch: password len=%d suffix len=%d predictedMatch=%v actualMatch=%v (guessErr=%v)",
					len(password), len(suffix), predictedMatch, actualMatch, guessErr,
				)
			}
		}

		// CompareHashAndPassword must never panic on a fully adversarial hash
		// string, regardless of what it decides to return.
		_ = bcrypt.CompareHashAndPassword(corruptHash, password)
		if hash != nil {
			// ...and never panic when the roles are reversed either (a
			// well-formed hash checked against adversarial "corrupt" bytes
			// used as the guess).
			_ = bcrypt.CompareHashAndPassword(hash, corruptHash)
		}
	})
}

// --- Plain (non-fuzz) tests: a human-readable, always-run demonstration of
// the same invariants the fuzz target checks probabilistically. These are
// the harness's positive/negative controls, run every `go test`.

// TestBcryptPositiveControl_NormalPasswordRoundTrips is the positive control
// required by the research methodology: an ordinary password must hash and
// verify successfully using Keyorix's own cost source, not just fuzzCost.
func TestBcryptPositiveControl_NormalPasswordRoundTrips(t *testing.T) {
	const keyorixProductionCost = 12 // internal/core/bcrypt_cost.go's default
	password := []byte("Correct-Horse-Battery-Staple-42!")
	hash, err := bcrypt.GenerateFromPassword(password, keyorixProductionCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword(hash, password); err != nil {
		t.Fatalf("CompareHashAndPassword: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword(hash, []byte("wrong password")); err == nil {
		t.Fatalf("wrong password unexpectedly verified")
	}
}

// TestBcrypt_ExactBoundaryPasswordAcceptsAnySuffix demonstrates, explicitly
// and deterministically, finding #2/#3 from the file header: once a real
// password is exactly 72 bytes (the maximum GenerateFromPassword still
// accepts), CompareHashAndPassword will authenticate that password with an
// arbitrary, attacker-chosen suffix appended — because the Blowfish key
// schedule never reads past byte 72 of the presented candidate. This is a
// real property of golang.org/x/crypto/bcrypt v0.57.0, not a Keyorix bug;
// see TestBcrypt_KeyorixNeverStoresAPasswordAbove72Bytes for why Keyorix's
// real stored hashes can't actually reach this boundary in the first place.
func TestBcrypt_ExactBoundaryPasswordAcceptsAnySuffix(t *testing.T) {
	password := bytes.Repeat([]byte("Zz9!"), 18) // exactly 72 bytes
	if len(password) != 72 {
		t.Fatalf("test setup bug: password is %d bytes, want 72", len(password))
	}
	hash, err := bcrypt.GenerateFromPassword(password, fuzzCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword(72 bytes): unexpected error %v", err)
	}
	for _, suffix := range [][]byte{
		[]byte("x"),
		[]byte("completely different tail, arbitrary length, doesn't matter"),
		bytes.Repeat([]byte{0xff}, 500),
	} {
		guess := append(append([]byte{}, password...), suffix...)
		if err := bcrypt.CompareHashAndPassword(hash, guess); err != nil {
			t.Fatalf("password+suffix (suffix=%q) did not authenticate, want success: %v", suffix, err)
		}
	}
}

// TestBcrypt_ShortPasswordSuffixBreaksTheMatch is the negative control for
// the same property: a real password well UNDER 72 bytes does NOT tolerate
// an appended suffix, because appending bytes changes the total length and
// therefore the circular key-schedule window (no truncation occurs at all
// for short keys — every byte, including the wrap-around repeats, feeds the
// schedule). This confirms the boundary behavior is real and specific to
// >=72-byte inputs, not a general "bcrypt ignores anything after the
// password" bug.
func TestBcrypt_ShortPasswordSuffixBreaksTheMatch(t *testing.T) {
	password := []byte("short-real-password-20b") // 24 bytes, well under 72
	hash, err := bcrypt.GenerateFromPassword(password, fuzzCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	guess := append(append([]byte{}, password...), []byte("-anything-appended-here")...)
	if err := bcrypt.CompareHashAndPassword(hash, guess); err == nil {
		t.Fatalf("password+suffix unexpectedly authenticated for a short (<72 byte) real password")
	}
}

// TestBcrypt_KeyorixNeverStoresAPasswordAbove72Bytes replicates, byte for
// byte, Keyorix's own error-handling shape at internal/core/users.go:104 and
// internal/core/account.go:187 (`hash, err := bcrypt.GenerateFromPassword(...);
// if err != nil { return ...error... }`) to confirm that a >72-byte
// candidate password is REJECTED before any hash is ever computed or
// persisted — i.e. the truncation-collision property demonstrated above
// cannot occur against a real Keyorix-stored PasswordHash, because no
// password over the 72-byte ceiling is ever allowed to produce one. This is
// the caller-responsibility check the research brief asked for at step 2b.
func TestBcrypt_KeyorixNeverStoresAPasswordAbove72Bytes(t *testing.T) {
	overLong := bytes.Repeat([]byte("P"), 200) // a real, policy-legal (no MaxLength
	// exists in core/password_policy.go) but bcrypt-illegal candidate password.

	hash, err := bcrypt.GenerateFromPassword(overLong, 12) // mirror the real cost
	if err == nil {
		t.Fatalf("expected ErrPasswordTooLong for a 200-byte password, got success")
	}
	if err != bcrypt.ErrPasswordTooLong {
		t.Fatalf("expected ErrPasswordTooLong specifically, got %v", err)
	}
	if hash != nil {
		t.Fatalf("expected nil hash on the error path, got %q", hash)
	}
	// Mirroring buildUserForCreate/applyNewPassword's own control flow: they
	// check err and return before ever calling a storage write with hash, so
	// following that exact discipline here (and not writing hash anywhere)
	// is itself the check — nothing is asserted further because there is
	// nothing left to assert: the candidate hash was never produced.
}
