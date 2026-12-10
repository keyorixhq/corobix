// Harness for pkcs7.PKCS7.VerifyWithChainAtTime, written from the prepared
// input file only.
//
// Oracle: no panic on attacker-chosen DER and attacker-chosen time. Relation
// from the doc comment: with a truststore the call "also verifies the chain",
// so it is at least as strict as the same call with a nil truststore. If the
// chain-checked call succeeds, the nil-truststore call must succeed too.
package h02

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
			SerialNumber:          big.NewInt(7),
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

// input layout: 8 bytes of unix seconds, then the DER.
func enc(sec int64, der []byte) []byte {
	b := make([]byte, 8, 8+len(der))
	binary.BigEndian.PutUint64(b, uint64(sec))
	return append(b, der...)
}

func FuzzPKCS7VerifyWithChainAtTime(f *testing.F) {
	setup()
	if der := signed([]byte("payload")); der != nil {
		f.Add(enc(1_800_000_000, der)) // inside validity
		f.Add(enc(1_000_000_000, der)) // before NotBefore
		f.Add(enc(2_000_000_000, der)) // after NotAfter
	}
	f.Add(enc(0, []byte{0x30, 0x00}))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 8 {
			return
		}
		at := time.Unix(int64(binary.BigEndian.Uint64(data[:8])>>2), 0)
		p7, err := pkcs7.Parse(data[8:])
		if err != nil || p7 == nil {
			return
		}
		withPool := p7.VerifyWithChainAtTime(pool, at)
		noPool := p7.VerifyWithChainAtTime(nil, at)
		if withPool == nil && noPool != nil {
			t.Fatalf("chain check passed but signature-only check failed: %v", noPool)
		}
	})
}

func TestPositiveControl_PKCS7VerifyWithChainAtTime(t *testing.T) {
	setup()
	der := signed([]byte("payload"))
	if der == nil {
		t.Fatal("could not build signed data")
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := p7.VerifyWithChainAtTime(pool, time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
	if err := p7.VerifyWithChainAtTime(pool, time.Unix(2_000_000_000, 0)); err == nil {
		t.Fatal("expired chain accepted")
	}
}
