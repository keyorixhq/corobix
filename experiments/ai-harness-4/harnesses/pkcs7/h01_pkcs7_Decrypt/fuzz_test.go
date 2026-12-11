// Harness for pkcs7.PKCS7.Decrypt (AI-HARNESS-4: stronger oracle).
//
// AI-HARNESS-3 only compared two calls of Decrypt with each other, so a Decrypt
// that returned (nil, nil) or an error for every message passed. This version
// seals a message itself (pkcs7.Encrypt is the constructor, not the function
// under test) and states what Decrypt must return:
//
//   - the recipient's certificate and key give the plaintext back, for every
//     content cipher the package offers (RSA key transport) and for ML-KEM-768
//     and ML-KEM-1024 recipients;
//   - a certificate that is not a recipient never decrypts the message;
//   - the right certificate with the wrong key never yields the plaintext;
//   - a key type the package does not support reports ErrUnsupportedAlgorithm;
//   - content that is not enveloped data reports ErrNotEncryptedContent.
//
// The raw-DER input still goes through Parse and Decrypt (no panic, and two
// unrelated recipients never both get the same non-empty plaintext).
// A second Decrypt call for determinism was dropped: the model checks above are
// stricter and RSA decryption is the expensive step of one exec.
package h01

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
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

type kemPair struct {
	cert *x509.Certificate
	key  crypto.PrivateKey
}

var (
	once       sync.Once
	mine, them pair
	ecKey      *ecdsa.PrivateKey
	kem768     kemPair
	kem1024    kemPair
)

func mkPair(cn string) pair {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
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

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// kemCert builds the recipient certificate shape the package accepts for an
// ML-KEM public key: key usage keyEncipherment only, the key in the SPKI.
func kemCert(oid asn1.ObjectIdentifier, pub []byte) *x509.Certificate {
	der, err := asn1.Marshal(spki{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)},
	})
	if err != nil {
		panic(err)
	}
	return &x509.Certificate{
		RawIssuer:               []byte{0x30, 0x00},
		RawSubjectPublicKeyInfo: der,
		SerialNumber:            big.NewInt(42),
		SubjectKeyId:            []byte("kem-key-id"),
		KeyUsage:                x509.KeyUsageKeyEncipherment,
		PublicKeyAlgorithm:      x509.UnknownPublicKeyAlgorithm,
	}
}

func setup() {
	once.Do(func() {
		mine, them = mkPair("mine"), mkPair("them")
		var err error
		if ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
		k768, err := mlkem.GenerateKey768()
		if err != nil {
			panic(err)
		}
		kem768 = kemPair{kemCert(pkcs7.OIDKeyAlgorithmMLKEM768, k768.EncapsulationKey().Bytes()), k768}
		k1024, err := mlkem.GenerateKey1024()
		if err != nil {
			panic(err)
		}
		kem1024 = kemPair{kemCert(pkcs7.OIDKeyAlgorithmMLKEM1024, k1024.EncapsulationKey().Bytes()), k1024}
	})
}

var rsaAlgs = []int{
	pkcs7.EncryptionAlgorithmDESCBC,
	pkcs7.EncryptionAlgorithmAES128CBC,
	pkcs7.EncryptionAlgorithmAES256CBC,
	pkcs7.EncryptionAlgorithmAES128GCM,
	pkcs7.EncryptionAlgorithmAES256GCM,
}

// withAlg runs fn with the package-wide content cipher set, then restores it.
func withAlg(alg int, fn func()) {
	saved := pkcs7.ContentEncryptionAlgorithm
	pkcs7.ContentEncryptionAlgorithm = alg
	defer func() { pkcs7.ContentEncryptionAlgorithm = saved }()
	fn()
}

// decryptFn is the signature of PKCS7.Decrypt; the positive control passes
// planted-bug variants through the same oracle.
type decryptFn func(p7 *pkcs7.PKCS7, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error)

func realDecrypt(p7 *pkcs7.PKCS7, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error) {
	return p7.Decrypt(cert, key)
}

func sealDER(plain []byte, alg int, to *x509.Certificate) ([]byte, error) {
	var der []byte
	var err error
	withAlg(alg, func() { der, err = pkcs7.Encrypt(plain, []*x509.Certificate{to}) })
	if err != nil {
		return nil, fmt.Errorf("Encrypt: %v", err)
	}
	return der, nil
}

func seal(plain []byte, alg int, to *x509.Certificate) (*pkcs7.PKCS7, error) {
	der, err := sealDER(plain, alg, to)
	if err != nil {
		return nil, err
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("Parse of our own message: %v", err)
	}
	return p7, nil
}

// checkModel is the oracle: every expectation is stated from the package
// documentation and the cryptographic meaning, not computed by Decrypt.
func checkModel(dec decryptFn, plain []byte, sel uint8) error {
	// 1. RSA key transport round trip with every content cipher.
	alg := rsaAlgs[int(sel)%len(rsaAlgs)]
	p7, err := seal(plain, alg, mine.cert)
	if err != nil {
		return err
	}
	got, err := dec(p7, mine.cert, mine.key)
	if err != nil {
		return fmt.Errorf("recipient could not decrypt (alg %d): %v", alg, err)
	}
	if !bytes.Equal(got, plain) {
		return fmt.Errorf("recipient got %d bytes back, sealed %d (alg %d)", len(got), len(plain), alg)
	}
	// 2. a certificate that is not a recipient never decrypts it.
	if out, err := dec(p7, them.cert, them.key); err == nil {
		return fmt.Errorf("non-recipient certificate decrypted the message (%d bytes)", len(out))
	}
	// 3. the right certificate with somebody else's key must not give the plaintext.
	if out, err := dec(p7, mine.cert, them.key); err == nil && len(plain) > 0 && bytes.Equal(out, plain) {
		return errors.New("wrong private key recovered the plaintext")
	}
	// 4. a key type the package does not support is reported as such.
	if _, err := dec(p7, mine.cert, ecKey); !errors.Is(err, pkcs7.ErrUnsupportedAlgorithm) {
		return fmt.Errorf("ECDSA key: want ErrUnsupportedAlgorithm, got %v", err)
	}
	// 5. pre-shared-key data is not enveloped data.
	var psk []byte
	var perr error
	// EncryptUsingPSK accepts only DES-CBC and AES-GCM as the content cipher (not AES-CBC).
	withAlg(pkcs7.EncryptionAlgorithmAES128GCM, func() {
		psk, perr = pkcs7.EncryptUsingPSK(plain, []byte("0123456789abcdef"))
	})
	if perr != nil {
		return fmt.Errorf("EncryptUsingPSK: %v", perr)
	}
	pp7, err := pkcs7.Parse(psk)
	if err != nil {
		return fmt.Errorf("Parse of PSK message: %v", err)
	}
	if _, err := dec(pp7, mine.cert, mine.key); !errors.Is(err, pkcs7.ErrNotEncryptedContent) {
		return fmt.Errorf("PSK data: want ErrNotEncryptedContent, got %v", err)
	}
	// 6. ML-KEM recipients (768 and 1024 by the low bit, CBC cipher by the next).
	kp := kem768
	if sel&1 != 0 {
		kp = kem1024
	}
	kalg := pkcs7.EncryptionAlgorithmAES128CBC
	if sel&2 != 0 {
		kalg = pkcs7.EncryptionAlgorithmAES256CBC
	}
	kp7, err := seal(plain, kalg, kp.cert)
	if err != nil {
		return err
	}
	kgot, err := dec(kp7, kp.cert, kp.key)
	if err != nil {
		return fmt.Errorf("ML-KEM recipient could not decrypt: %v", err)
	}
	if !bytes.Equal(kgot, plain) {
		return fmt.Errorf("ML-KEM recipient got %d bytes back, sealed %d", len(kgot), len(plain))
	}
	return nil
}

func FuzzPKCS7Decrypt(f *testing.F) {
	setup()
	for i, plain := range [][]byte{nil, []byte("x"), []byte("hello"), bytes.Repeat([]byte("secret"), 40)} {
		der, _ := sealDER(plain, rsaAlgs[i%len(rsaAlgs)], mine.cert)
		f.Add(der, plain, uint8(i))
	}
	f.Add([]byte{0x30, 0x00}, []byte("y"), uint8(7))
	for sel := uint8(0); sel < 5; sel++ {
		f.Add([]byte(nil), []byte("hello"), sel)
	}
	f.Fuzz(func(t *testing.T, der, plain []byte, sel uint8) {
		if err := checkModel(realDecrypt, plain, sel); err != nil {
			t.Fatal(err)
		}
		if len(der) == 0 {
			return
		}
		p7, err := pkcs7.Parse(der)
		if err != nil || p7 == nil {
			return
		}
		a, errA := p7.Decrypt(mine.cert, mine.key)
		if b, errB := p7.Decrypt(them.cert, them.key); errA == nil && errB == nil && len(a) > 0 && bytes.Equal(a, b) {
			t.Fatalf("two unrelated recipients both decrypted the same message")
		}
	})
}

// The oracle must pass the real Decrypt and must fire on each planted bug.
func TestPositiveControl_PKCS7Decrypt(t *testing.T) {
	setup()
	plain := []byte("hello")
	for sel := uint8(0); sel < 5; sel++ {
		if err := checkModel(realDecrypt, plain, sel); err != nil {
			t.Fatalf("oracle rejects the real Decrypt (sel %d): %v", sel, err)
		}
	}
	bugs := map[string]decryptFn{
		"returns nothing and no error": func(*pkcs7.PKCS7, *x509.Certificate, crypto.PrivateKey) ([]byte, error) {
			return nil, nil
		},
		"ignores the recipient certificate": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			return p7.Decrypt(mine.cert, mine.key)
		},
		"loses the error class of an unsupported key": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			out, err := p7.Decrypt(c, k)
			if errors.Is(err, pkcs7.ErrUnsupportedAlgorithm) {
				return nil, errors.New("some other error")
			}
			return out, err
		},
		"loses the error class of non-enveloped data": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			out, err := p7.Decrypt(c, k)
			if errors.Is(err, pkcs7.ErrNotEncryptedContent) {
				return nil, errors.New("some other error")
			}
			return out, err
		},
		"does not decrypt ML-KEM recipients": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			if _, ok := k.(*rsa.PrivateKey); !ok {
				if _, isEC := k.(*ecdsa.PrivateKey); !isEC {
					return nil, pkcs7.ErrUnsupportedAlgorithm
				}
			}
			return p7.Decrypt(c, k)
		},
	}
	for name, bug := range bugs {
		if err := checkModel(bug, plain, 0); err == nil {
			t.Errorf("oracle did not notice the planted bug: %s", name)
		}
	}
}
