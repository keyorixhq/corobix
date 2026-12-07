// Structural fuzzing for go-webauthn/webauthn's attestation verification path.
//
// FuzzWebAuthnCredentialResponse (fuzz_test.go) hands protocol.ParseCredentialCreationResponseBytes
// raw, entirely-unstructured fuzzed JSON bytes. That target's 1435-seed corpus produces 0% coverage on
// every attestation-format-specific validation handler (attestation_packed.go, attestation_androidkey.go,
// attestation_apple.go, attestation_fido_u2f.go, attestation_compound.go) and on the top-level
// AttestationObject.Verify / VerifyAttestation and ParsedCredentialAssertionData.Verify, because no random
// byte string ever contains a real ECDSA key, a real signature over authData||clientDataHash, and a
// CBOR-canonical attestationObject envelope all at once.
//
// This file builds one genuinely valid structural example instead of relying on random mutation to find
// one. The base example is not hand-forged crypto -- it is the WebAuthn Level 3 spec's own published
// §16.3 "Self Attestation (Packed) - ES256" test vector (https://www.w3.org/TR/webauthn-3/#sctn-test-vectors),
// the same bytes go-webauthn/webauthn's own specification_vectors_e2e_test.go uses to prove full
// Parse -> Verify success end to end. Reusing it here means the positive control is validated by the
// upstream project itself, not merely asserted by this harness.
//
// The attestationObject CBOR is then decomposed field-by-field (fmt / authData / attStmt.alg / attStmt.sig)
// using the library's own webauthncbor helpers (a thin, canonical-CBOR fxamacker/cbor/v2 wrapper), so a
// fuzz target can corrupt one chosen field as a typed Go value and remarshal, instead of mutating opaque
// bytes and almost never landing back inside a well-formed envelope. This is the CBOR analogue of the
// encoding/asn1-decompose-mutate-remarshal technique used against digitorus/pkcs7's nested SignedData.
package libsfuzz

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// ---- Base positive control: WebAuthn Level 3 §16.3 Self Attestation (Packed) - ES256.
//
// Reproduced verbatim from go-webauthn/webauthn's own
// protocol/specification_vectors_e2e_test.go (PackedSelfES256 case) and protocol/fuzz_test.go
// (fuzzSpecVectorsRegistration, same case) -- not independently re-derived, so any transcription
// mistake here would show up as the round-trip / positive-control checks below failing, not as a
// silently-wrong "valid" seed.
const (
	waAttestationObjectHex = "a363666d74667061636b65646761747453746d74a263616c672663736967584630440220067a20754ab925005dbf378097c92120031581c73228d1fb4f5b881bcd7da98302207fc7b147558c7c0eba3af18bd9d121fa3d3a26d17fe3f220272178f473b6006d68617574684461746158a4bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b55d00000000df850e09db6afbdfab51697791506cfc0020455ef34e2043a87db3d4afeb39bbcb6cc32df9347c789a865ecdca129cbef58ca5010203262001215820eb151c8176b225cc651559fecf07af450fd85802046656b34c18f6cf193843c5225820927b8aa427a2be1b8834d233a2d34f61f13bfd44119c325d5896e183fee484f2"
	waClientDataJSONHex    = "7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a2265476e4374334c55745936366b336a506a796e6962506b31716e666644616966715a774c33417032392d55222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a205539685458764b453255526b4d6e625f307859485667227d"
	waCredentialIDHex      = "455ef34e2043a87db3d4afeb39bbcb6cc32df9347c789a865ecdca129cbef58c"
	waChallengeHex         = "7869c2b772d4b58eba9378cf8f29e26cf935aa77df0da89fa99c0bdc0a76f7e5"

	waRPID   = "example.org"
	waOrigin = "https://example.org"
)

// waHexBytes decodes a hex constant with no *testing.T/F dependency, for use from plain helper
// functions (waVerify, waClientDataHash) that run outside a test body's direct scope. All callers pass
// fixed, known-good constants, so a decode error here is a bug in this file, not fuzzer input.
func waHexBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("webauthn fuzz harness: bad hex constant: " + err.Error())
	}

	return b
}

func waMustHex(tb testing.TB, s string) []byte {
	tb.Helper()

	return waHexBytes(s)
}

func waB64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// waBuildRegistrationJSON builds the JSON body ParseCredentialCreationResponseBytes expects, from a
// (possibly mutated) attestationObject and the fixed clientDataJSON/credential ID.
func waBuildRegistrationJSON(credentialID, attestationObject, clientDataJSON []byte) []byte {
	id := waB64URL(credentialID)

	data, _ := json.Marshal(map[string]any{
		"id":    id,
		"rawId": id,
		"type":  "public-key",
		"response": map[string]any{
			"attestationObject": waB64URL(attestationObject),
			"clientDataJSON":    waB64URL(clientDataJSON),
		},
	})

	return data
}

var waCredParams = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
}

// waVerify runs the same registration Verify call specification_vectors_e2e_test.go uses for this exact
// vector (storedChallenge, RPID "example.org", origin "https://example.org", no top-origin requirement,
// cross-origin disallowed, user verification not required, user PRESENCE required, no metadata provider).
func waVerify(pcc *protocol.ParsedCredentialCreationData) error {
	challenge := waB64URL(waHexBytes(waChallengeHex))

	_, err := pcc.Verify(
		challenge,
		waRPID,
		[]string{waOrigin},
		nil,
		nil,
		protocol.TopOriginDefaultVerificationMode,
		false, // allowCrossOrigin
		false, // verifyUser (UV)
		true,  // verifyUserPresence (UP)
		nil,   // mds
		waCredParams,
		protocol.AttestationPolicy{},
		protocol.SignaturePolicy{},
	)

	return err
}

// TestWebAuthnPositiveControl_PackedSelfES256Verifies is the positive control required before any fuzzing:
// the unmutated spec vector must parse AND fully cryptographically verify (real ECDSA P-256 key, real
// self-attestation signature over authData||SHA256(clientDataJSON)).
func TestWebAuthnPositiveControl_PackedSelfES256Verifies(t *testing.T) {
	body := waBuildRegistrationJSON(waMustHex(t, waCredentialIDHex), waMustHex(t, waAttestationObjectHex), waMustHex(t, waClientDataJSONHex))

	pcc, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		t.Fatalf("ParseCredentialCreationResponseBytes: %v", err)
	}

	if pcc.Response.AttestationObject.Format != "packed" {
		t.Fatalf("expected packed format, got %q", pcc.Response.AttestationObject.Format)
	}

	if err := waVerify(pcc); err != nil {
		t.Fatalf("Verify: %v (expected full success: real key + real self-attestation signature)", err)
	}
}

// ---- CBOR field-level decompose / mutate / remarshal.
//
// wireAttestationObject mirrors the CBOR map keys of the real (unexported-detail) AttestationObject wire
// format: {fmt: tstr, authData: bstr, attStmt: map}. webauthncbor.Marshal/Unmarshal are the library's own
// canonical (CTAP2) CBOR codec, so a round trip through this mirror produces exactly the bytes the real
// parser expects -- confirmed below by a zero-mutation round-trip test before any mutation is trusted.
type wireAttestationObject struct {
	Fmt      string         `cbor:"fmt"`
	AuthData []byte         `cbor:"authData"`
	AttStmt  map[string]any `cbor:"attStmt"`
}

func waDecodeWire(tb testing.TB, raw []byte) wireAttestationObject {
	tb.Helper()

	var w wireAttestationObject
	if err := webauthncbor.Unmarshal(raw, &w); err != nil {
		tb.Fatalf("webauthncbor.Unmarshal: %v", err)
	}

	return w
}

func waEncodeWire(w wireAttestationObject) ([]byte, error) {
	return webauthncbor.Marshal(&w)
}

// TestWebAuthnCBORRoundTrip_ZeroMutation proves the decompose/remarshal path is byte-semantically correct
// BEFORE it is trusted for mutation, per this campaign's standing methodology (verified first against
// pkcs7's ASN.1 decompose/remarshal by round-tripping with zero mutation and confirming an identical
// result). A mismatch here would mean "valid" mutated seeds are silently drifting from the real wire
// format for reasons unrelated to the intended mutation.
func TestWebAuthnCBORRoundTrip_ZeroMutation(t *testing.T) {
	raw := waMustHex(t, waAttestationObjectHex)

	w := waDecodeWire(t, raw)

	reencoded, err := waEncodeWire(w)
	if err != nil {
		t.Fatalf("waEncodeWire: %v", err)
	}

	if !bytes.Equal(raw, reencoded) {
		t.Fatalf("round trip is not byte-identical:\n original: %x\nreencoded: %x", raw, reencoded)
	}

	// And the round-tripped bytes must still parse and verify, not just byte-match.
	body := waBuildRegistrationJSON(waMustHex(t, waCredentialIDHex), reencoded, waMustHex(t, waClientDataJSONHex))

	pcc, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		t.Fatalf("ParseCredentialCreationResponseBytes on round-tripped bytes: %v", err)
	}

	if err := waVerify(pcc); err != nil {
		t.Fatalf("Verify on round-tripped bytes: %v", err)
	}
}

// waAuthDataFlagsOffset is the byte offset of the flags octet within RawAuthData: 32 bytes of RPID hash,
// then 1 flags byte, then a 4-byte counter, then (since this vector has the AT flag set) attested
// credential data. See AuthenticatorData.Unmarshal in protocol/authenticator.go.
const waAuthDataFlagsOffset = 32

// waMutateFlags returns authData with the flags byte at offset 32 XORed with xor. XORing (rather than
// setting/clearing a literal bit) keeps the mutation reachable from a single fuzzer-chosen byte while
// still letting individual-bit test cases pick the exact bit via xor value.
func waMutateFlags(authData []byte, xor byte) []byte {
	out := bytes.Clone(authData)
	if len(out) > waAuthDataFlagsOffset {
		out[waAuthDataFlagsOffset] ^= xor
	}

	return out
}

// FuzzWebAuthnAttestationObjectMutation is the structural fuzz target this file exists to build: it starts
// from the always-valid PackedSelfES256 vector, applies one or more field-level CBOR mutations chosen by
// the fuzzer as ordinary typed Go values, remarshals, and feeds the result through the SAME parse+verify
// path a real relying party uses. Because the base structure is valid, mutated inputs land inside the
// attestation-format dispatch and signature-verification code that FuzzWebAuthnCredentialResponse's raw
// byte-mutation never reaches.
//
// Self-checking invariants asserted on every run (never "just don't crash"):
//   - clearing the User Present flag bit, with verifyUserPresence=true passed to Verify, must always be
//     rejected -- if it is ever accepted, that is a user-presence-enforcement bypass.
//   - swapping the attStmt "alg" to a COSE algorithm identifier that does not match the credential's own
//     advertised key algorithm, while leaving the real key and signature bytes untouched, must always be
//     rejected -- if it is ever accepted, that is a self-attestation algorithm-confusion bypass.
//   - overriding "fmt" to "none" while attStmt still carries a real (non-empty) attestation statement must
//     always be rejected -- this is the AttestationObject.VerifyAttestation "format none with attestation
//     present" downgrade check; the assertion is that the outer JSON/CBOR fmt field cannot be used to
//     smuggle a real attestation statement past it.
//
// No case is expected to panic; a panic is a crash finding regardless of which mutation triggered it.
func FuzzWebAuthnAttestationObjectMutation(f *testing.F) {
	baseAttObj := waMustHex(f, waAttestationObjectHex)
	baseCredID := waMustHex(f, waCredentialIDHex)
	baseCDJ := waMustHex(f, waClientDataJSONHex)

	type seed struct {
		mutateFmt   bool
		fmt         string
		mutateSig   bool
		sigIdx      uint8
		sigXor      uint8
		mutateAlg   bool
		alg         int64
		mutateFlags bool
		flagsXor    uint8
	}

	seeds := []seed{
		{},                                  // identity: no mutation at all, must still verify.
		{mutateFlags: true, flagsXor: 0x01}, // flip UP bit off.
		{mutateFlags: true, flagsXor: 0x04}, // flip UV bit off (not enforced here; verifyUser=false).
		{mutateSig: true, sigIdx: 0, sigXor: 0xff},    // corrupt first signature byte.
		{mutateAlg: true, alg: -257},                  // RS256: mismatched vs. the real EC key's alg (-7).
		{mutateFmt: true, fmt: "none"},                // downgrade attempt: claim "none" with a real attStmt.
		{mutateFmt: true, fmt: "totally-unknown-fmt"}, // unregistered format name.
		{mutateFmt: true, fmt: ""},                    // empty format name.
	}

	for _, s := range seeds {
		f.Add(s.mutateFmt, s.fmt, s.mutateSig, s.sigIdx, s.sigXor, s.mutateAlg, s.alg, s.mutateFlags, s.flagsXor)
	}

	f.Fuzz(func(t *testing.T, mutateFmt bool, fmtOverride string, mutateSig bool, sigIdx uint8, sigXor uint8, mutateAlg bool, alg int64, mutateFlags bool, flagsXor uint8) {
		w := waDecodeWire(t, baseAttObj)

		if mutateFlags {
			w.AuthData = waMutateFlags(w.AuthData, flagsXor)
		}

		if mutateFmt {
			w.Fmt = fmtOverride
		}

		if mutateSig {
			if sig, ok := w.AttStmt["sig"].([]byte); ok && len(sig) > 0 {
				mutated := bytes.Clone(sig)
				mutated[int(sigIdx)%len(mutated)] ^= sigXor
				w.AttStmt["sig"] = mutated
			}
		}

		if mutateAlg {
			w.AttStmt["alg"] = alg
		}

		mutatedRaw, err := waEncodeWire(w)
		if err != nil {
			// A value the fuzzer can construct through this struct (string/[]byte/int64 map entries) that
			// the library's own canonical encoder refuses is not this target's concern -- webauthncbor.Marshal
			// is fully exercised elsewhere. Nothing to verify if there is nothing to feed the parser.
			return
		}

		body := waBuildRegistrationJSON(baseCredID, mutatedRaw, baseCDJ)

		pcc, err := protocol.ParseCredentialCreationResponseBytes(body)
		if err != nil {
			return
		}

		verifyErr := waVerify(pcc)

		// Invariant 1: clearing UP (bit 0 of the flags byte) must never verify clean when
		// verifyUserPresence=true is requested (it always is, in waVerify).
		if mutateFlags && flagsXor&0x01 != 0 && verifyErr == nil {
			t.Fatalf("FINDING: user-presence bypass -- flags XOR 0x%02x (clears UP) still verified with no error", flagsXor)
		}

		// Invariant 2: an attStmt "alg" that does not match the real EC key's own advertised algorithm
		// (AlgES256 == -7 for this vector) must never verify clean.
		if mutateAlg && alg != int64(webauthncose.AlgES256) && verifyErr == nil {
			t.Fatalf("FINDING: self-attestation algorithm-confusion bypass -- attStmt alg=%d (key alg=%d) still verified with no error", alg, webauthncose.AlgES256)
		}

		// Invariant 3: "fmt" downgraded to "none" while attStmt still carries a real, non-empty
		// attestation statement must never verify clean.
		if mutateFmt && fmtOverride == "none" && len(w.AttStmt) > 0 && verifyErr == nil {
			t.Fatalf("FINDING: attestation format downgrade bypass -- fmt=\"none\" with non-empty attStmt still verified with no error")
		}
	})
}

// waClientDataHash is unused directly by the fuzz target (Verify recomputes it internally from
// clientDataJSON) but is kept here, computed the same way the library computes it, as a documented
// cross-check available to anyone extending this file toward VerifyAttestation's lower-level, hash-only
// entry point.
func waClientDataHash() [32]byte {
	return sha256.Sum256(waHexBytes(waClientDataJSONHex))
}
