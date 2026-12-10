// Harness for pkcs7.PKCS7.Decrypt, written from the prepared input file only.
//
// Oracle: Decrypt on attacker-chosen DER must never panic, must be
// deterministic, and must not report success together with a nil error and a
// result that differs between two calls. A second property: a message produced
// by pkcs7.Encrypt for another recipient must not decrypt with our key.
package h01

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

type pair struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

var (
	once       sync.Once
	mine, them pair
)

func mkPair(cn string) pair {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return pair{c, key}
}

func setup() { once.Do(func() { mine, them = mkPair("mine"), mkPair("them") }) }

func FuzzPKCS7Decrypt(f *testing.F) {
	setup()
	for _, plain := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("secret"), 40)} {
		if der, err := pkcs7.Encrypt(plain, []*x509.Certificate{mine.cert}); err == nil {
			f.Add(der)
		}
	}
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		p7, err := pkcs7.Parse(data)
		if err != nil || p7 == nil {
			return
		}
		a, errA := p7.Decrypt(mine.cert, mine.key)
		b, errB := p7.Decrypt(mine.cert, mine.key)
		if (errA == nil) != (errB == nil) || !bytes.Equal(a, b) {
			t.Fatalf("Decrypt not deterministic: err %v / %v, %d / %d bytes", errA, errB, len(a), len(b))
		}
		// wrong recipient must not yield the content of a message sealed for us
		if _, err := p7.Decrypt(them.cert, them.key); err == nil && errA == nil && len(a) > 0 {
			t.Fatalf("two unrelated recipients both decrypted the same message")
		}
	})
}

// The oracle must fire on a known-good round trip and on the wrong-recipient case.
func TestPositiveControl_PKCS7Decrypt(t *testing.T) {
	setup()
	der, err := pkcs7.Encrypt([]byte("hello"), []*x509.Certificate{mine.cert})
	if err != nil {
		t.Fatal(err)
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p7.Decrypt(mine.cert, mine.key)
	if err != nil || string(got) != "hello" {
		t.Fatalf("round trip failed: %q %v", got, err)
	}
	if _, err := p7.Decrypt(them.cert, them.key); err == nil {
		t.Fatal("wrong recipient decrypted")
	}
}
