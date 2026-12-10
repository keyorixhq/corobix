// Harness for pkcs7.PKCS7.VerifyWithOpts, written from the prepared input
// file only.
//
// Oracle: no panic for attacker-chosen DER and attacker-chosen
// x509.VerifyOptions fields (CurrentTime, KeyUsages, roots present or not).
// Relation from the doc comment: with Roots set the chain is checked too, so
// success with Roots implies success with empty options (signature only).
package h03

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

var (
	once sync.Once
	cert *x509.Certificate
	key  *rsa.PrivateKey
	pool *x509.CertPool
)

func setup() {
	once.Do(func() {
		var err error
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(9),
			Subject:               pkix.Name{CommonName: "root"},
			NotBefore:             time.Unix(1_700_000_000, 0),
			NotAfter:              time.Unix(1_900_000_000, 0),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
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
	})
}

func signed(content []byte) []byte {
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil
	}
	if err := sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
		return nil
	}
	der, err := sd.Finish()
	if err != nil {
		return nil
	}
	return der
}

// input layout: 1 flag byte, 8 bytes of unix seconds, then the DER.
func enc(flags byte, sec int64, der []byte) []byte {
	b := make([]byte, 9, 9+len(der))
	b[0] = flags
	binary.BigEndian.PutUint64(b[1:], uint64(sec))
	return append(b, der...)
}

func FuzzPKCS7VerifyWithOpts(f *testing.F) {
	setup()
	if der := signed([]byte("payload")); der != nil {
		f.Add(enc(1, 1_800_000_000, der))
		f.Add(enc(1, 1_000_000_000, der))
		f.Add(enc(0, 0, der))
		f.Add(enc(3, 1_800_000_000, der))
	}
	f.Add(enc(1, 0, []byte{0x30, 0x00}))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 9 {
			return
		}
		flags := data[0]
		opts := x509.VerifyOptions{CurrentTime: time.Unix(int64(binary.BigEndian.Uint64(data[1:9])>>2), 0)}
		if flags&1 != 0 {
			opts.Roots = pool
		}
		if flags&2 != 0 {
			opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
		}
		p7, err := pkcs7.Parse(data[9:])
		if err != nil || p7 == nil {
			return
		}
		withOpts := p7.VerifyWithOpts(opts)
		bare := p7.VerifyWithOpts(x509.VerifyOptions{})
		if opts.Roots != nil && withOpts == nil && bare != nil {
			t.Fatalf("chain check passed but signature-only check failed: %v", bare)
		}
	})
}

func TestPositiveControl_PKCS7VerifyWithOpts(t *testing.T) {
	setup()
	der := signed([]byte("payload"))
	if der == nil {
		t.Fatal("could not build signed data")
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := p7.VerifyWithOpts(x509.VerifyOptions{Roots: pool, CurrentTime: time.Unix(1_800_000_000, 0)}); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
	if err := p7.VerifyWithOpts(x509.VerifyOptions{Roots: x509.NewCertPool()}); err == nil {
		t.Fatal("empty trust store accepted")
	}
}
