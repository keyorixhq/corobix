// Standalone fuzz harness for golang.org/x/text's secure/precis + unicode/norm,
// mirroring the exact normalization pipeline keyorix's internal/identity.go
// applies to identity-bearing strings (usernames, role/group/project names,
// secret names). identity.go's package is Go-"internal" and cannot be
// imported from this separate module (internal-package visibility is
// enforced by import path regardless of module boundary), so the two
// profiles below are copied verbatim from identity.go rather than imported:
//
//	foldedProfile = precis.NewFreeform(precis.LowerCase(), precis.Norm(norm.NFC))
//	addressProfile = precis.OpaqueString
//
// Version pinned to keyorix's root go.mod: golang.org/x/text v0.42.0 (NOT
// v0.57.0 — checked via `go list -m golang.org/x/text` / go.mod directly;
// v0.57.0 does not appear anywhere in keyorix's dependency graph).
package libsfuzz

import (
	"testing"

	"golang.org/x/text/secure/precis"
	"golang.org/x/text/unicode/norm"
)

// foldedProfile / addressProfile: copied verbatim from
// keyorix/internal/identity/identity.go (see file header above).
var (
	foldedProfile  = precis.NewFreeform(precis.LowerCase(), precis.Norm(norm.NFC))
	addressProfile = precis.OpaqueString
)

// FuzzPrecisIdentityNormalize exercises both keyorix identity-normalization
// profiles with a string param (no signature/certificate structure to build,
// so a raw string fuzz param is appropriate here). Self-checking invariants:
//
//  1. Idempotence: normalizing an already-normalized string must reproduce
//     the identical result, for both profiles AND for bare norm.NFC. A
//     violation here is a genuine bug (in the library or in how the two
//     profiles are combined), not merely an interesting data point.
//  2. No panic (implicit — a fuzz target that panics is reported by `go test
//     -fuzz` as a failure regardless of any t.Fatal).
//
// This target does NOT assert anything about homograph/confusable
// collisions — see precis_confusables_test.go, which classifies known
// confusable pairs as data points rather than pass/fail conditions, per the
// task's framing that collision may be in-scope or out-of-scope for what
// PRECIS actually promises.
func FuzzPrecisIdentityNormalize(f *testing.F) {
	// Realistic seeds.
	f.Add("alice")
	f.Add("Alice.Smith-01")
	f.Add("prod team")
	f.Add("PROD_KEY")
	f.Add("")
	f.Add(" ")

	// Confusable / homograph seeds (Cyrillic vs Latin look-alikes).
	f.Add("аdmin")  // Cyrillic а (U+0430) + "dmin" vs Latin "admin"
	f.Add("admin")  // Pure-Latin control for the pair above
	f.Add("раypal") // Cyrillic р (U+0440) + а (U+0430) + "ypal"
	f.Add("paypal")

	// Turkish dotless-i family (case-folding interaction, RFC-independent
	// locale question).
	f.Add("İstanbul") // İ (dotted capital I, U+0130)
	f.Add("istanbul")
	f.Add("I") // plain ASCII capital I
	f.Add("ı") // ı (dotless lowercase, U+0131)

	// Invisible / bidi-control seeds.
	f.Add("admin‍")  // trailing ZWJ
	f.Add("ad‌min")  // embedded ZWNJ
	f.Add("‮admin‬") // RIGHT-TO-LEFT OVERRIDE ... POP
	f.Add("؜admin")  // Arabic Letter Mark prefix
	f.Add("admin​")  // trailing zero-width space

	// Deep combining-character sequence (amplification shape): one base
	// rune followed by many combining acute accents. NFC has to attempt to
	// compose/reorder the whole run.
	deepCombining := "a"
	for i := 0; i < 200; i++ {
		deepCombining += "́" // COMBINING ACUTE ACCENT
	}
	f.Add(deepCombining)

	f.Fuzz(func(t *testing.T, s string) {
		// --- bare norm.NFC idempotence -------------------------------
		n1 := norm.NFC.String(s)
		n2 := norm.NFC.String(n1)
		if n1 != n2 {
			t.Fatalf("norm.NFC not idempotent: NFC(%q) = %q, NFC(NFC(%q)) = %q", s, n1, s, n2)
		}
		if !norm.NFC.IsNormalString(n1) {
			t.Fatalf("norm.NFC.String(%q) = %q is not reported as normalized", s, n1)
		}

		// --- FoldedName profile idempotence ---------------------------
		if folded1, err1 := foldedProfile.String(s); err1 == nil {
			folded2, err2 := foldedProfile.String(folded1)
			if err2 != nil {
				t.Fatalf("foldedProfile not idempotent: first pass %q -> %q (ok), second pass errored: %v", s, folded1, err2)
			}
			if folded1 != folded2 {
				t.Fatalf("foldedProfile not idempotent: %q -> %q -> %q", s, folded1, folded2)
			}
		}

		// --- AddressName profile idempotence --------------------------
		if addr1, err1 := addressProfile.String(s); err1 == nil {
			addr2, err2 := addressProfile.String(addr1)
			if err2 != nil {
				t.Fatalf("addressProfile not idempotent: first pass %q -> %q (ok), second pass errored: %v", s, addr1, err2)
			}
			if addr1 != addr2 {
				t.Fatalf("addressProfile not idempotent: %q -> %q -> %q", s, addr1, addr2)
			}
		}
	})
}
