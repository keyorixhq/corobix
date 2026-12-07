package pkcs7

import (
	"bytes"
	"crypto/x509"
	"testing"
)

// These fuzz targets exercise the exported parsing/decoding surface of the
// package against arbitrary bytes. The primary oracle everywhere is "no panic,
// no hang, no fatal"; several targets add a stronger structural oracle
// (round-trip or idempotence) documented on each function.

// seedSignedData builds a small, valid SignedData once so that the structural
// fuzz targets start from a real DER encoding and mutate outward from it.
func seedSignedData(tb testing.TB) []byte {
	tb.Helper()
	pair, err := createTestCertificate(x509.SHA256WithRSA)
	if err != nil {
		tb.Fatalf("createTestCertificate: %v", err)
	}
	sd, err := NewSignedData([]byte("hello fuzz"))
	if err != nil {
		tb.Fatalf("NewSignedData: %v", err)
	}
	sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA256)
	if err := sd.AddSigner(pair.Certificate, *pair.PrivateKey, SignerInfoConfig{}); err != nil {
		tb.Fatalf("AddSigner: %v", err)
	}
	der, err := sd.Finish()
	if err != nil {
		tb.Fatalf("Finish: %v", err)
	}
	return der
}

// parseStructuralSeeds returns byte inputs that reach as many content types and
// BER encoding shapes as possible for the Parse-driven targets.
func parseStructuralSeeds(tb testing.TB) [][]byte {
	seeds := [][]byte{
		{},
		mustDecodePEM([]byte(testPKCS7)), // indefinite-length BER signed data
		seedSignedData(tb),
	}
	if deg, err := DegenerateCertificate([]byte{0x30, 0x00}); err == nil {
		seeds = append(seeds, deg)
	}
	if enc, err := EncryptUsingPSK([]byte("content"), []byte("8bytekey")); err == nil {
		seeds = append(seeds, enc)
	}
	return seeds
}

// FuzzParseProcess drives Parse and then every exported method that is
// reachable from an attacker-controlled, parsed PKCS7 value. Oracle: no panic /
// hang / fatal for any input or method combination.
//
// Does NOT verify: that Verify's accept/reject decision is cryptographically
// correct (it uses no trust store here), nor that Decrypt returns the right
// plaintext (no matching recipient key is supplied). It only asserts the code
// stays memory-safe and terminating on hostile input.
func FuzzParseProcess(f *testing.F) {
	for _, seed := range parseStructuralSeeds(f) {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input []byte) {
		p7, err := Parse(input)
		if err != nil || p7 == nil {
			return
		}
		// Signature verification over an empty trust store (no chain check).
		_ = p7.Verify()
		_ = p7.VerifyWithChain(nil)
		_ = p7.VerifyWithChain(x509.NewCertPool())
		_ = p7.VerifyWithOpts(x509.VerifyOptions{})

		// Accessors over parsed, attacker-controlled fields.
		_ = p7.GetOnlySigner()

		// Signed-attribute decoding with a few concrete output shapes.
		var sTime interface{}
		_ = p7.UnmarshalSignedAttribute(OIDAttributeSigningTime, &sTime)
		var mdBytes []byte
		_ = p7.UnmarshalSignedAttribute(OIDAttributeMessageDigest, &mdBytes)

		// PSK decryption path over arbitrary key lengths (encryptedData only).
		for _, klen := range []int{0, 8, 16, 24, 32} {
			key := make([]byte, klen)
			_, _ = p7.DecryptUsingPSK(key)
		}
	})
}

// FuzzBER2DER exercises the BER-to-DER transcoder that every Parse call runs
// first. Oracles:
//   - no panic / hang / fatal;
//   - idempotence: a successful transcoding is already DER, so transcoding it
//     again must succeed and produce identical bytes;
//   - bounded output: DER output must not be super-linear in the input. DER is a
//     canonicalisation, so output is bounded by a small factor of the input.
//
// Does NOT verify: that the DER is semantically equivalent to the BER per X.690
// (only that the transform is stable and non-amplifying).
func FuzzBER2DER(f *testing.F) {
	for _, seed := range parseStructuralSeeds(f) {
		if len(seed) > 0 {
			f.Add(seed)
		}
	}
	f.Add([]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00}) // indefinite length
	f.Add([]byte{0x24, 0x80, 0x04, 0x01, 0x41, 0x00, 0x00}) // constructed OCTET STRING

	f.Fuzz(func(t *testing.T, input []byte) {
		der, err := ber2der(input)
		if err != nil {
			return
		}
		// Bounded work: DER canonicalisation must not amplify. The factor is
		// deliberately loose; a regression like the historical BER->DER blow-up
		// would exceed any small constant factor.
		if len(der) > 4*len(input)+64 {
			t.Fatalf("ber2der amplified %d input bytes to %d output bytes", len(input), len(der))
		}
		// Idempotence: output is DER, so re-transcoding must succeed identically.
		der2, err2 := ber2der(der)
		if err2 != nil {
			t.Fatalf("ber2der(ber2der(x)) failed: %v (input %x)", err2, input)
		}
		if !bytes.Equal(der, der2) {
			t.Fatalf("ber2der not idempotent:\n  der1=%x\n  der2=%x\n  input=%x", der, der2, input)
		}
	})
}

// FuzzDegenerateCertificate feeds arbitrary bytes as the "certificate" blob.
// Oracle: no panic, and any successfully produced structure must be parseable
// by Parse (the two are inverse enough that Parse must not panic on the output).
//
// Does NOT verify: that the embedded bytes are a valid certificate (the function
// does not parse them) nor that Parse recovers them unchanged.
func FuzzDegenerateCertificate(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add(mustDecodePEM([]byte(testPKCS7)))

	f.Fuzz(func(t *testing.T, cert []byte) {
		out, err := DegenerateCertificate(cert)
		if err != nil {
			return
		}
		// The produced DER must be safe to parse (no panic/hang).
		_, _ = Parse(out)
	})
}

// FuzzEncryptDecryptPSKRoundTrip checks the EncryptUsingPSK -> Parse ->
// DecryptUsingPSK round trip over arbitrary content. Oracle: a message we just
// encrypted with a known key must decrypt back to the exact same bytes.
//
// It uses the default ContentEncryptionAlgorithm (DES-CBC, 8-byte key) and does
// NOT mutate that global, to stay race-free under -parallel. It therefore does
// NOT cover the AES-GCM/AES-CBC PSK paths (those need the global changed, which
// is not concurrency-safe); those are covered by the non-fuzz unit tests.
func FuzzEncryptDecryptPSKRoundTrip(f *testing.F) {
	f.Add([]byte("content"))
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xAB}, 64))

	key := []byte("8bytekey")
	f.Fuzz(func(t *testing.T, content []byte) {
		enc, err := EncryptUsingPSK(content, key)
		if err != nil {
			return
		}
		p7, err := Parse(enc)
		if err != nil {
			t.Fatalf("Parse of our own EncryptUsingPSK output failed: %v", err)
		}
		pt, err := p7.DecryptUsingPSK(key)
		if err != nil {
			t.Fatalf("DecryptUsingPSK of our own ciphertext failed: %v", err)
		}
		if !bytes.Equal(pt, content) {
			t.Fatalf("PSK round trip mismatch:\n  in =%x\n  out=%x", content, pt)
		}
	})
}
