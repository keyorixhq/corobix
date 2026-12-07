// Package digitorussiblingwave1 is pair 1 of the sibling-entry-point
// differential pilot: two routes inside digitorus/pkcs7 and
// digitorus/timestamp that do the same job are fed the same input and must
// agree. Pins: see PINS (enforced by ../check-pins.sh).
//
// Route pairs and oracles:
//
//	P1  pkcs7 VerifyWithChain(pool) vs VerifyWithChainAtTime(pool, T), T being
//	    the signing-time attribute when present, "now" otherwise.
//	    Oracle VERIFY-TIME: accept/reject differs.
//	P2  pkcs7 chain verification vs plain Verify(). A chain route that accepts
//	    has also checked the signature, so Verify() must accept too.
//	    Oracle CHAIN-IMPLIES-SIG.
//	T1  timestamp Parse(token) vs ParseResponse(granted response around the
//	    same token). Oracles ACCEPT-DIFF and VALUE-DIFF.
//
// P1/P2 oracles apply to single-signer messages only. A disagreement is a
// candidate, not a finding: triage by reading both paths first.
package digitorussiblingwave1

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"

	"fuzzcorpus/fuzzguard"
)

func guarded(t *testing.T, label string, n int, fn func()) {
	t.Helper()
	fuzzguard.FuzzGuard(t.Fatalf, label, func() {
		fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, label, n, 16<<20, 8<<10, fn)
	})
}

// ---- seeds -----------------------------------------------------------------

func newSeedCert() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sibling-seed"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

var seedContent = []byte("sibling content")

// pkcs7Seeds: attached with signed attributes, detached, and without
// attributes (the legacy path).
func pkcs7Seeds() ([][]byte, error) {
	cert, key, err := newSeedCert()
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, v := range []struct{ detach, noAttr bool }{{false, false}, {true, false}, {false, true}} {
		sd, err := pkcs7.NewSignedData(seedContent)
		if err != nil {
			return nil, err
		}
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
		if v.noAttr {
			err = sd.SignWithoutAttr(cert, key, pkcs7.SignerInfoConfig{})
		} else {
			err = sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{})
		}
		if err != nil {
			return nil, err
		}
		if v.detach {
			sd.Detach()
		}
		b, err := sd.Finish()
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

type tsResp struct {
	Status struct{ Status int }
	Token  asn1.RawValue
}

type tsRespRaw struct {
	Status asn1.RawValue
	Token  asn1.RawValue
}

var tsHashed = func() []byte { h := sha256.Sum256([]byte("sibling message")); return h[:] }()

// tsSeeds: a token carrying the TSA certificate and one without.
func tsSeeds() ([][]byte, error) {
	cert, key, err := newSeedCert()
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, withCert := range []bool{true, false} {
		ts := timestamp.Timestamp{
			HashAlgorithm:     crypto.SHA256,
			HashedMessage:     tsHashed,
			Time:              time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC),
			Accuracy:          time.Second,
			Policy:            asn1.ObjectIdentifier{1, 2, 3, 4},
			AddTSACertificate: withCert,
		}
		resp, err := ts.CreateResponse(cert, key)
		if err != nil {
			return nil, err
		}
		tok, err := tokenOf(resp)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	return out, nil
}

func tokenOf(resp []byte) ([]byte, error) {
	var r tsRespRaw
	if _, err := asn1.Unmarshal(resp, &r); err != nil {
		return nil, err
	}
	return r.Token.FullBytes, nil
}

// wrapGranted builds a DER TimeStampResp with status "granted" around token.
func wrapGranted(token []byte) ([]byte, bool) {
	if len(token) == 0 {
		return nil, false
	}
	var r tsResp
	r.Token = asn1.RawValue{FullBytes: token}
	b, err := asn1.Marshal(r)
	return b, err == nil
}

// berOuter rewrites the outer header of a DER token as indefinite-length BER.
func berOuter(token []byte) []byte {
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(token, &rv); err != nil || rv.Class != 0 || rv.Tag != 16 || !rv.IsCompound {
		return nil
	}
	out := []byte{0x30, 0x80}
	out = append(out, rv.Bytes...)
	return append(out, 0, 0)
}

// ---- P1 / P2: pkcs7 verification routes ------------------------------------

type p7routes struct {
	chain  func(p7 *pkcs7.PKCS7, pool *x509.CertPool) error
	atTime func(p7 *pkcs7.PKCS7, pool *x509.CertPool, t time.Time) error
	sig    func(p7 *pkcs7.PKCS7) error
}

var realP7 = p7routes{
	chain: func(p7 *pkcs7.PKCS7, pool *x509.CertPool) error { return p7.VerifyWithChain(pool) },
	atTime: func(p7 *pkcs7.PKCS7, pool *x509.CertPool, t time.Time) error {
		return p7.VerifyWithChainAtTime(pool, t)
	},
	sig: func(p7 *pkcs7.PKCS7) error { return p7.Verify() },
}

func poolFor(p7 *pkcs7.PKCS7, mode uint8) *x509.CertPool {
	switch mode % 3 {
	case 1:
		pool := x509.NewCertPool()
		for _, c := range p7.Certificates {
			pool.AddCert(c)
		}
		return pool
	case 2:
		return x509.NewCertPool() // non-nil, empty
	}
	return nil
}

// p7Check returns the name of the first violated oracle, or "".
func p7Check(data []byte, mode uint8, r p7routes) string {
	p7, err := pkcs7.Parse(data)
	if err != nil {
		return ""
	}
	pool := poolFor(p7, mode)
	var st time.Time
	hasSigningTime := p7.UnmarshalSignedAttribute(pkcs7.OIDAttributeSigningTime, &st) == nil && !st.IsZero()
	t0 := time.Now()
	if hasSigningTime {
		t0 = st
	}
	errA := r.chain(p7, pool)
	errB := r.atTime(p7, pool, t0)
	errC := r.sig(p7)
	if len(p7.Signers) != 1 {
		return ""
	}
	if (errA == nil) != (errB == nil) {
		if hasSigningTime {
			return "VERIFY-TIME"
		}
		// no signing time: re-check so a validity boundary crossed between
		// the two calls is not reported
		if (r.chain(p7, pool) == nil) != (r.atTime(p7, pool, time.Now()) == nil) {
			return "VERIFY-TIME"
		}
	}
	if pool != nil && (errA == nil || errB == nil) && errC != nil {
		return "CHAIN-IMPLIES-SIG"
	}
	return ""
}

func FuzzPKCS7VerifyRoutes(f *testing.F) {
	seeds, err := pkcs7Seeds()
	if err != nil {
		f.Fatalf("seed generation failed: %v", err)
	}
	for _, s := range seeds {
		for m := uint8(0); m < 3; m++ {
			f.Add(s, m)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		if len(data) > 64<<10 {
			return
		}
		var v string
		guarded(t, "digitorus/pkcs7", len(data), func() { v = p7Check(data, mode, realP7) })
		if v != "" {
			t.Fatalf("%s: input len %d, mode %d", v, len(data), mode%3) // never the bytes
		}
	})
}

// ---- T1: timestamp Parse vs ParseResponse ----------------------------------

type tsRoutes struct {
	token    func([]byte) (*timestamp.Timestamp, error)
	response func([]byte) (*timestamp.Timestamp, error)
}

var realTS = tsRoutes{token: timestamp.Parse, response: timestamp.ParseResponse}

// KNOWN DIFFERENCE (sibling-1): timestamp.Parse goes through pkcs7.Parse, which
// converts BER to DER, so a token with an indefinite-length outer header
// (30 80 ... 00 00) parses. ParseResponse reads the token as an asn1.RawValue
// inside a DER response and encoding/asn1 rejects indefinite length. Waived
// ONLY when Parse accepts, ParseResponse rejects AND the token starts 30 80.
// TestKnownSibling1Canary fails if it stops reproducing.
func tsAcceptWaived(token []byte, errA, errB error) bool {
	return errA == nil && errB != nil && len(token) > 1 && token[0] == 0x30 && token[1] == 0x80
}

func tsEqual(a, b *timestamp.Timestamp) bool {
	sameBig := func(x, y *big.Int) bool {
		if x == nil || y == nil {
			return x == y
		}
		return x.Cmp(y) == 0
	}
	return a.HashAlgorithm == b.HashAlgorithm &&
		bytes.Equal(a.HashedMessage, b.HashedMessage) &&
		a.Time.Equal(b.Time) &&
		a.Accuracy == b.Accuracy &&
		sameBig(a.SerialNumber, b.SerialNumber) &&
		a.Policy.Equal(b.Policy) &&
		a.Ordering == b.Ordering &&
		sameBig(a.Nonce, b.Nonce) &&
		a.Qualified == b.Qualified &&
		a.AddTSACertificate == b.AddTSACertificate &&
		len(a.Certificates) == len(b.Certificates) &&
		len(a.Extensions) == len(b.Extensions)
}

// tsCheck returns the first violated oracle, or "". waived is true when a
// disagreement was absorbed by the known-difference waiver.
func tsCheck(token []byte, r tsRoutes) (v string, waived bool) {
	wrapped, ok := wrapGranted(token)
	if !ok {
		return "", false
	}
	a, errA := r.token(token)
	b, errB := r.response(wrapped)
	if (errA == nil) != (errB == nil) {
		if !waiversOff() && tsAcceptWaived(token, errA, errB) {
			return "", true
		}
		return "ACCEPT-DIFF", false
	}
	if errA == nil && !tsEqual(a, b) {
		return "VALUE-DIFF", false
	}
	return "", false
}

func FuzzTimestampParseRoutes(f *testing.F) {
	seeds, err := tsSeeds()
	if err != nil {
		f.Fatalf("seed generation failed: %v", err)
	}
	for _, s := range seeds {
		f.Add(s)
		if b := berOuter(s); b != nil {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, token []byte) {
		if len(token) > 64<<10 {
			return
		}
		var v string
		guarded(t, "digitorus/timestamp", len(token), func() { v, _ = tsCheck(token, realTS) })
		if v != "" {
			t.Fatalf("%s: token len %d", v, len(token))
		}
	})
}
