// Harness for pkcs7.PKCS7.VerifyWithOpts (AI-HARNESS-4: stronger oracle).
//
// AI-HARNESS-3 compared "chain check passed" with "signature-only check
// passed" and never made CurrentTime zero, never used a certificate with an
// extended key usage, and never asked a message to verify. This version signs
// one message itself with a fixed signing time and states the outcome from the
// meaning of the options:
//
//   - a message with no signers never verifies;
//   - a message whose content was changed after signing reports a message
//     digest mismatch, whatever the options say;
//   - with Roots set, the chain is checked at CurrentTime: outside the
//     certificate's validity the message is rejected, inside it is accepted;
//     with CurrentTime zero the check happens at the signing time (inside the
//     validity here);
//   - with Roots set, the key usages in the options must be satisfied by the
//     certificate (it only allows code signing): none given means "any", Any and
//     CodeSigning pass, ServerAuth does not;
//   - without Roots no chain check happens: the signature alone decides.
//
// Raw attacker DER still goes through Parse and both option sets (no panic,
// and success with Roots implies success without).
package h03

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

const (
	notBefore   = 1_700_000_000
	notAfter    = 1_900_000_000
	signingTime = 1_800_000_000
)

var (
	once   sync.Once
	cert   *x509.Certificate
	key    *rsa.PrivateKey
	pool   *x509.CertPool
	signed []byte
)

func setup() {
	once.Do(func() {
		var err error
		key, err = rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			panic(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(9),
			Subject:               pkix.Name{CommonName: "root"},
			NotBefore:             time.Unix(notBefore, 0),
			NotAfter:              time.Unix(notAfter, 0),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			panic(err)
		}
		cert, err = x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		pool = x509.NewCertPool()
		pool.AddCert(cert)
		signed = sign([]byte("payload"))
	})
}

// sign signs content with an explicit signing time so the outcome does not
// depend on the clock.
func sign(content []byte) []byte {
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		panic(err)
	}
	cfg := pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{
		{Type: pkcs7.OIDAttributeSigningTime, Value: time.Unix(signingTime, 0).UTC()},
	}}
	if err := sd.AddSigner(cert, key, cfg); err != nil {
		panic(err)
	}
	der, err := sd.Finish()
	if err != nil {
		panic(err)
	}
	return der
}

// flag bits of the model input
const (
	fRoots      = 1 << 0
	fUsageShift = 1 // two bits: 0 unspecified, 1 Any, 2 ServerAuth, 3 CodeSigning
	fZeroTime   = 1 << 3
	fTamper     = 1 << 4
	fNoSigners  = 1 << 5
)

func usages(flags byte) []x509.ExtKeyUsage {
	switch (flags >> fUsageShift) & 3 {
	case 1:
		return []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	case 2:
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case 3:
		return []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}
	return nil
}

type verifyFn func(p7 *pkcs7.PKCS7, opts x509.VerifyOptions) error

func realVerify(p7 *pkcs7.PKCS7, opts x509.VerifyOptions) error { return p7.VerifyWithOpts(opts) }

// checkModel returns an error when verify disagrees with the expectation.
// skipped is true for times too close to the validity edges to be sure about.
func checkModel(verify verifyFn, flags byte, ts int64) (err error, skipped bool) {
	if d := ts - notBefore; d >= -1 && d <= 1 {
		return nil, true
	}
	if d := ts - notAfter; d >= -1 && d <= 1 {
		return nil, true
	}
	p7, perr := pkcs7.Parse(signed)
	if perr != nil {
		return fmt.Errorf("our own signed message does not parse: %v", perr), false
	}
	opts := x509.VerifyOptions{KeyUsages: usages(flags)}
	if flags&fRoots != 0 {
		opts.Roots = pool
	}
	if flags&fZeroTime == 0 {
		opts.CurrentTime = time.Unix(ts, 0)
	}
	if flags&fTamper != 0 {
		p7.Content = append(append([]byte(nil), p7.Content...), 'x')
	}
	if flags&fNoSigners != 0 {
		p7.Signers = nil
	}
	got := verify(p7, opts)

	switch {
	case flags&fNoSigners != 0:
		if got == nil {
			return errors.New("message without signers verified"), false
		}
	case flags&fTamper != 0:
		var mm *pkcs7.MessageDigestMismatchError
		if !errors.As(got, &mm) {
			return fmt.Errorf("changed content: want a message digest mismatch, got %v", got), false
		}
	default:
		want := true
		if flags&fRoots != 0 {
			if flags&fZeroTime == 0 && (ts < notBefore || ts > notAfter) {
				want = false
			}
			if (flags>>fUsageShift)&3 == 2 {
				want = false
			}
		}
		if want && got != nil {
			return fmt.Errorf("valid message rejected (flags %#x, time %d): %v", flags, ts, got), false
		}
		if !want && got == nil {
			return fmt.Errorf("message accepted although the options forbid it (flags %#x, time %d)", flags, ts), false
		}
	}
	return nil, false
}

func FuzzPKCS7VerifyWithOpts(f *testing.F) {
	setup()
	in := int64(signingTime)
	f.Add(byte(fRoots), in, signed)                                 // unspecified usage, inside validity
	f.Add(byte(fRoots|2<<fUsageShift), in, []byte(nil))             // explicit ServerAuth: forbidden
	f.Add(byte(fRoots|3<<fUsageShift), in, []byte(nil))             // CodeSigning
	f.Add(byte(fRoots|1<<fUsageShift), in, []byte(nil))             // Any
	f.Add(byte(fRoots), int64(1_000_000_000), []byte(nil))          // before notBefore
	f.Add(byte(fRoots), int64(2_000_000_000), []byte(nil))          // after notAfter
	f.Add(byte(fRoots|fZeroTime), int64(0), []byte(nil))            // checked at signing time
	f.Add(byte(0), int64(1_000_000_000), []byte(nil))               // no roots: time ignored
	f.Add(byte(fRoots|fTamper), in, []byte(nil))                    // changed content
	f.Add(byte(fRoots|fTamper|fZeroTime), int64(0), []byte(nil))    // changed content, zero time
	f.Add(byte(fTamper|fZeroTime), int64(0), []byte(nil))           // changed content, no roots
	f.Add(byte(fNoSigners), in, []byte(nil))                        // no signers
	f.Add(byte(fRoots|fNoSigners|fZeroTime), int64(0), []byte(nil)) // no signers, zero time
	f.Add(byte(fRoots), int64(0), []byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, flags byte, ts int64, raw []byte) {
		if err, _ := checkModel(realVerify, flags, ts); err != nil {
			t.Fatal(err)
		}
		if len(raw) == 0 {
			return
		}
		p7, err := pkcs7.Parse(raw)
		if err != nil || p7 == nil {
			return
		}
		opts := x509.VerifyOptions{KeyUsages: usages(flags), CurrentTime: time.Unix(ts, 0)}
		if flags&fRoots != 0 {
			opts.Roots = pool
		}
		withOpts := p7.VerifyWithOpts(opts)
		bare := p7.VerifyWithOpts(x509.VerifyOptions{})
		if opts.Roots != nil && withOpts == nil && bare != nil {
			t.Fatalf("chain check passed but signature-only check failed: %v", bare)
		}
	})
}

type tcase struct {
	flags byte
	ts    int64
}

// The oracle must pass the real VerifyWithOpts and must fire on each planted bug.
func TestPositiveControl_PKCS7VerifyWithOpts(t *testing.T) {
	setup()
	cases := []tcase{
		{fRoots, signingTime},
		{fRoots | 1<<fUsageShift, signingTime},
		{fRoots | 2<<fUsageShift, signingTime},
		{fRoots | 3<<fUsageShift, signingTime},
		{fRoots, 1_000_000_000},
		{fRoots, 2_000_000_000},
		{fRoots | fZeroTime, 0},
		{0, 1_000_000_000},
		{fRoots | fTamper, signingTime},
		{fRoots | fTamper | fZeroTime, 0},
		{fTamper | fZeroTime, 0},
		{fNoSigners, signingTime},
		{fRoots | fNoSigners | fZeroTime, 0},
	}
	for _, c := range cases {
		if err, _ := checkModel(realVerify, c.flags, c.ts); err != nil {
			t.Fatalf("oracle rejects the real VerifyWithOpts: %v", err)
		}
	}
	bugs := map[string]verifyFn{
		"accepts everything": func(*pkcs7.PKCS7, x509.VerifyOptions) error { return nil },
		"rejects everything": func(*pkcs7.PKCS7, x509.VerifyOptions) error { return errors.New("no") },
		"ignores CurrentTime": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			o.CurrentTime = time.Time{}
			return p7.VerifyWithOpts(o)
		},
		"ignores the key usages": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			o.KeyUsages = nil
			return p7.VerifyWithOpts(o)
		},
		"ignores the roots": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			o.Roots = nil
			return p7.VerifyWithOpts(o)
		},
		"accepts a message without signers": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			if len(p7.Signers) == 0 {
				return nil
			}
			return p7.VerifyWithOpts(o)
		},
	}
	for name, bug := range bugs {
		caught := false
		for _, c := range cases {
			if err, _ := checkModel(bug, c.flags, c.ts); err != nil {
				caught = true
				break
			}
		}
		if !caught {
			t.Errorf("oracle did not notice the planted bug: %s", name)
		}
	}
}
