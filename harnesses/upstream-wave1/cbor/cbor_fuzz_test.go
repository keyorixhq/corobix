// Package cborwave1 fuzzes fxamacker/cbor/v2 (v2.9.4, Keyorix's pin) through
// go-webauthn/webauthn v0.18.2's own CBOR entry points — webauthncbor.Unmarshal,
// UnmarshalFirst and Marshal — so every input is decoded with the exact
// DecMode a WebAuthn relying party uses on unauthenticated attestation data:
//
//	DupMapKey: DupMapKeyEnforcedAPF, MaxNestedLevels: 5,
//	IndefLength: IndefLengthForbidden, TagsMd: TagsForbidden
//
// Calling the exported wrappers (not a copied DecOptions literal) means the
// options under test cannot drift from what go-webauthn ships.
//
// Upstream context: cbor has no public fuzz targets; its README says the
// maintainer fuzzes privately before each release. Expect low crash yield;
// the value here is the property oracles below, which check that each
// restriction this DecMode claims is actually enforced, against an
// independent structural walker (cborwalk_test.go) that shares no code with
// the library.
//
// Existing coverage this does not duplicate: harnesses/libs
// FuzzWebAuthnAttestationObjectMutation mutates VALID attestation objects
// field-by-field to test go-webauthn's verification logic; it never feeds
// the CBOR layer arbitrary bytes.
package cborwave1

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"fuzzcorpus/fuzzguard"
)

// Allocation envelope for one decode of an n-byte input. Decoding into `any`
// legitimately costs O(n) with a sizeable constant (each 1-byte item can
// become an interface value plus a map entry), so 4 KiB per input byte sits
// well above that while still catching a declared-length preallocation
// (a 9-byte header can declare 2^64 elements). 16 MiB baseline absorbs
// fuzzer/GC noise. Same shape as FuzzDigitorusPKCS7BoundedWork's envelope.
const (
	allocBaseline = 16 << 20
	allocPerByte  = 4 << 10
)

func guarded(t *testing.T, label string, n int, fn func()) {
	t.Helper()
	fuzzguard.FuzzGuard(t.Fatalf, label, func() {
		fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, label, n, allocBaseline, allocPerByte, fn)
	})
}

// FuzzCBORWebAuthnModeAny decodes arbitrary bytes into `any` with
// go-webauthn's DecMode and asserts, on every ACCEPTED input:
//
//  1. well-formed and complete: the walker parses it and consumes exactly
//     len(data) bytes (Unmarshal must reject trailing bytes — its doc says so);
//  2. MaxNestedLevels(5) held: walker depth <= 5;
//  3. IndefLengthForbidden held: no indefinite-length item anywhere;
//  4. TagsForbidden held: no tag anywhere;
//  5. DupMapKeyEnforcedAPF held: no map has two value-equal integer/string
//     keys (e.g. 0x01 and 0x18 0x01 — a duplicate "fmt"-style key is the
//     classic parser-differential lever);
//  6. UnmarshalFirst agrees: it accepts too and reports n == len(data);
//  7. canonical re-encoding is stable: Marshal(v) decodes under the same
//     strict mode, and Marshal of that equals Marshal(v) byte-for-byte.
//
// Any violation of 1-6 is a decoder-restriction bypass (logic finding);
// a 7 violation is an encode/decode asymmetry. Hangs and disproportionate
// allocation are caught by FuzzGuard / FuzzAssertBoundedAllocation.
func FuzzCBORWebAuthnModeAny(f *testing.F) {
	for _, s := range seeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var (
			v       any
			decErr  error
			v2      any
			firstN  int
			firstOK bool
		)
		guarded(t, "webauthncbor.Unmarshal(any)", len(data), func() {
			decErr = webauthncbor.Unmarshal(data, &v)
		})
		guarded(t, "webauthncbor.UnmarshalFirst(any)", len(data), func() {
			var err error
			firstN, err = webauthncbor.UnmarshalFirst(data, &v2)
			firstOK = err == nil
		})

		// UnmarshalFirst on its own: whatever it consumed must be exactly one
		// complete item per the walker (go-webauthn uses n to locate the bytes
		// following the extensions map in authenticator data).
		if firstOK {
			w, werr := walk(data)
			if werr != nil {
				t.Fatalf("UnmarshalFirst accepted an item the walker finds malformed (%v)", werr)
			}
			if w.end != firstN {
				t.Fatalf("UnmarshalFirst reported n=%d, walker item ends at %d", firstN, w.end)
			}
			checkRestrictions(t, "UnmarshalFirst", w)
		}

		if decErr != nil {
			return
		}
		w, werr := walk(data)
		if werr != nil {
			t.Fatalf("Unmarshal accepted input the walker finds malformed (%v)", werr)
		}
		if w.end != len(data) {
			t.Fatalf("Unmarshal accepted %d trailing bytes after a complete item", len(data)-w.end)
		}
		checkRestrictions(t, "Unmarshal", w)
		if !firstOK || firstN != len(data) {
			t.Fatalf("Unmarshal accepted but UnmarshalFirst ok=%v n=%d (len %d)", firstOK, firstN, len(data))
		}

		enc1, err := webauthncbor.Marshal(v)
		if err != nil {
			// some decodable values have no CTAP2 encoding (e.g. NaN payloads
			// are fine, but this is where an unencodable value would show);
			// not a property violation by itself
			return
		}
		var v3 any
		if err := webauthncbor.Unmarshal(enc1, &v3); err != nil {
			t.Fatalf("strict decoder rejects the library's own canonical encoding: %v", err)
		}
		enc2, err := webauthncbor.Marshal(v3)
		if err != nil {
			t.Fatalf("re-encoding a re-decoded value failed: %v", err)
		}
		if !bytes.Equal(enc1, enc2) {
			t.Fatalf("canonical encoding not stable across a decode round-trip (%d vs %d bytes)", len(enc1), len(enc2))
		}
	})
}

func checkRestrictions(t *testing.T, who string, w walkResult) {
	t.Helper()
	if w.maxDepth > 5 {
		t.Fatalf("%s accepted nesting depth %d > MaxNestedLevels 5", who, w.maxDepth)
	}
	if w.indef {
		t.Fatalf("%s accepted an indefinite-length item under IndefLengthForbidden", who)
	}
	if w.tag {
		t.Fatalf("%s accepted a tag under TagsForbidden", who)
	}
	if w.dupKey {
		t.Fatalf("%s accepted a map with duplicate keys under DupMapKeyEnforcedAPF", who)
	}
}

// FuzzCBORWebAuthnTyped decodes into the real go-webauthn types that receive
// attacker bytes during a registration ceremony: AttestationObject (whose
// custom two-pass UnmarshalCBOR decodes attStmt as a map or, for the
// "compound" format, an array) and the COSE public-key structs. Asserts:
//
//  1. no panic / hang / disproportionate allocation on any shape;
//  2. AttestationObject's documented invariant: at most one of AttStatement
//     and SubStatements is populated, and SubStatements only for "compound";
//  3. AttestationObject's documented receiver reset: decoding b into a value
//     that already holds a's decode equals decoding b into a fresh value
//     ("decoding into one which already holds an attestation object replaces
//     it rather than adding to it" — attestation.go doc comment).
//
// Two inputs (a, b) so the fuzzer can explore 3 independently.
func FuzzCBORWebAuthnTyped(f *testing.F) {
	ss := seeds()
	for i, s := range ss {
		f.Add(s, ss[(i+1)%len(ss)])
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		n := len(a) + len(b)
		guarded(t, "webauthncose structs", n, func() {
			var pk webauthncose.PublicKeyData
			var ec webauthncose.EC2PublicKeyData
			var rsa webauthncose.RSAPublicKeyData
			var okp webauthncose.OKPPublicKeyData
			_ = webauthncbor.Unmarshal(a, &pk)
			_ = webauthncbor.Unmarshal(a, &ec)
			_ = webauthncbor.Unmarshal(a, &rsa)
			_ = webauthncbor.Unmarshal(a, &okp)
			_, _ = webauthncose.ParsePublicKey(a)
		})

		var (
			fresh, reused protocol.AttestationObject
			errFresh      error
			errA          error
		)
		guarded(t, "AttestationObject.UnmarshalCBOR", n, func() {
			errA = webauthncbor.Unmarshal(a, &reused)
			errFresh = webauthncbor.Unmarshal(b, &fresh)
		})
		if errA == nil {
			checkStatementShape(t, &reused)
		}
		if errFresh != nil {
			return
		}
		checkStatementShape(t, &fresh)
		if errA != nil {
			return // reuse property needs a populated receiver
		}
		var errB error
		guarded(t, "AttestationObject.UnmarshalCBOR(reused)", n, func() {
			errB = webauthncbor.Unmarshal(b, &reused)
		})
		if errB != nil {
			t.Fatalf("b decodes into a fresh AttestationObject but not into a reused one: %v", errB)
		}
		if !reflect.DeepEqual(fresh, reused) {
			t.Fatalf("decoding into a reused AttestationObject left state from the previous object (fmt %q)", fresh.Format)
		}
	})
}

func checkStatementShape(t *testing.T, ao *protocol.AttestationObject) {
	t.Helper()
	if ao.AttStatement != nil && ao.SubStatements != nil {
		t.Fatalf("both AttStatement and SubStatements populated (fmt %q)", ao.Format)
	}
	if ao.SubStatements != nil && protocol.AttestationFormat(ao.Format) != protocol.AttestationFormatCompound {
		t.Fatalf("SubStatements populated for non-compound fmt %q", ao.Format)
	}
}
