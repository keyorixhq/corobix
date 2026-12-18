// Harness for pkcs7.PKCS7.Decrypt, written from the prepared input file only.
//
// Oracle: Decrypt on attacker-chosen DER must never panic, must be
// deterministic, and must not report success together with a nil error and a
// result that differs between two calls. A second property: a message produced
// by pkcs7.Encrypt for another recipient must not decrypt with our key.
//
// ETHARD2 additions (mutation-health survivors, see ../../../ETHARD2-NOTE.md).
// The original oracle never required Decrypt to SUCCEED on anything, so a
// Decrypt that rejects good messages (or wrongly maps errors) was invisible.
// oracle() now also builds messages with known answers from the fuzz bytes
// (RSA key transport with every content cipher, with a skipped non-sequence
// recipient, ML-KEM-768/1024 key transport) and requires: round trip equals the
// plaintext; a wrong recipient / wrong key / foreign message type fails with the
// documented error; structurally tampered ML-KEM envelopes (version, KEM
// version, algorithm identifiers, KEK length, wrapped key) fail. A malformed
// KeyTransRecipientInfo must be reported as such.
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
	"strings"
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

func setup() { once.Do(func() { mine, them = mkPair("mine"), mkPair("them"); setupKEM() }) }

type decryptFn func(p7 *pkcs7.PKCS7, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error)

func realDecrypt(p7 *pkcs7.PKCS7, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error) {
	return p7.Decrypt(cert, key)
}

func FuzzPKCS7Decrypt(f *testing.F) {
	setup()
	for _, plain := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("secret"), 40)} {
		if der, err := pkcs7.Encrypt(plain, []*x509.Certificate{mine.cert}); err == nil {
			f.Add(der)
		}
	}
	f.Add([]byte{0x30, 0x00})
	// ETHARD2: constructed-case seeds. The first byte selects the content
	// cipher (RSA path) and the ML-KEM parameter set / AES variant; the rest is
	// the plaintext. One per selector value, plus the empty plaintext.
	for sel := byte(0); sel < 8; sel++ {
		f.Add(append([]byte{sel}, "payload"...))
	}
	f.Add([]byte{0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := oracle(realDecrypt, data); err != nil {
			t.Fatal(err)
		}
	})
}

// ---- ML-KEM fixtures (fake certificates: only the fields Encrypt/Decrypt use) ----

var (
	kem768, kem768b *mlkem.DecapsulationKey768
	kem1024         *mlkem.DecapsulationKey1024
	kemCert768      *x509.Certificate
	kemCert1024     *x509.Certificate
	kemCert768b     *x509.Certificate

	algMu sync.Mutex
)

type spkiT struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func kemCert(oid asn1.ObjectIdentifier, pub []byte, serial int64, ski string) *x509.Certificate {
	der, err := asn1.Marshal(spkiT{pkix.AlgorithmIdentifier{Algorithm: oid}, asn1.BitString{Bytes: pub, BitLength: len(pub) * 8}})
	if err != nil {
		panic(err)
	}
	return &x509.Certificate{
		RawIssuer:               []byte{0x30, 0x00},
		RawSubjectPublicKeyInfo: der,
		SerialNumber:            big.NewInt(serial),
		SubjectKeyId:            []byte(ski),
		KeyUsage:                x509.KeyUsageKeyEncipherment,
		PublicKeyAlgorithm:      x509.UnknownPublicKeyAlgorithm,
	}
}

func setupKEM() {
	var err error
	if kem768, err = mlkem.GenerateKey768(); err != nil {
		panic(err)
	}
	if kem768b, err = mlkem.GenerateKey768(); err != nil {
		panic(err)
	}
	if kem1024, err = mlkem.GenerateKey1024(); err != nil {
		panic(err)
	}
	kemCert768 = kemCert(pkcs7.OIDKeyAlgorithmMLKEM768, kem768.EncapsulationKey().Bytes(), 42, "kem-768")
	kemCert768b = kemCert(pkcs7.OIDKeyAlgorithmMLKEM768, kem768b.EncapsulationKey().Bytes(), 43, "kem-768-b")
	kemCert1024 = kemCert(pkcs7.OIDKeyAlgorithmMLKEM1024, kem1024.EncapsulationKey().Bytes(), 44, "kem-1024")
}

// encryptWith runs pkcs7.Encrypt under a chosen package-level cipher setting.
func encryptWith(alg int, content []byte, rcpt ...*x509.Certificate) ([]byte, error) {
	algMu.Lock()
	defer algMu.Unlock()
	old := pkcs7.ContentEncryptionAlgorithm
	pkcs7.ContentEncryptionAlgorithm = alg
	defer func() { pkcs7.ContentEncryptionAlgorithm = old }()
	return pkcs7.Encrypt(content, rcpt)
}

var rsaAlgs = []int{pkcs7.EncryptionAlgorithmDESCBC, pkcs7.EncryptionAlgorithmAES128CBC, pkcs7.EncryptionAlgorithmAES256CBC,
	pkcs7.EncryptionAlgorithmAES128GCM, pkcs7.EncryptionAlgorithmAES256GCM}

// mirrors of the unexported wire structures (needed to tamper with envelopes)
type ciT struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}
type envT struct {
	Version        int
	RecipientInfos []asn1.RawValue `asn1:"set"`
	ECI            asn1.RawValue
}
type otherT struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}
type kemInfoT struct {
	Version      int
	RecipientID  asn1.RawValue
	KEM          pkix.AlgorithmIdentifier
	Ciphertext   []byte
	KDF          pkix.AlgorithmIdentifier
	KEKLength    int
	UKM          []byte `asn1:"optional,explicit,tag:0"`
	Wrap         pkix.AlgorithmIdentifier
	EncryptedKey []byte
}

func decodeEnv(der []byte) (ciT, envT, error) {
	var ci ciT
	if rest, err := asn1.Unmarshal(der, &ci); err != nil || len(rest) != 0 {
		return ci, envT{}, fmt.Errorf("harness: outer decode: %v", err)
	}
	var env envT
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, &env); err != nil || len(rest) != 0 {
		return ci, env, fmt.Errorf("harness: envelope decode: %v", err)
	}
	return ci, env, nil
}

func encodeEnv(ci ciT, env envT) ([]byte, error) {
	inner, err := asn1.Marshal(env)
	if err != nil {
		return nil, err
	}
	ci.Content = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}
	return asn1.Marshal(ci)
}

func decodeKEM(raw asn1.RawValue) (kemInfoT, error) {
	var info kemInfoT
	seq, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: raw.Bytes})
	if err != nil {
		return info, err
	}
	var other otherT
	if _, err := asn1.Unmarshal(seq, &other); err != nil {
		return info, err
	}
	_, err = asn1.Unmarshal(other.Value.FullBytes, &info)
	return info, err
}

func encodeKEM(info kemInfoT, typ asn1.ObjectIdentifier) (asn1.RawValue, error) {
	kd, err := asn1.Marshal(info)
	if err != nil {
		return asn1.RawValue{}, err
	}
	seq, err := asn1.Marshal(otherT{Type: typ, Value: asn1.RawValue{FullBytes: kd}})
	if err != nil {
		return asn1.RawValue{}, err
	}
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(seq, &rv); err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{Class: 2, Tag: 4, IsCompound: true, Bytes: rv.Bytes}, nil
}

// tamperKEM re-encodes a one-recipient ML-KEM envelope after mut changed it.
func tamperKEM(der []byte, mut func(env *envT, info *kemInfoT, typ *asn1.ObjectIdentifier)) ([]byte, error) {
	ci, env, err := decodeEnv(der)
	if err != nil {
		return nil, err
	}
	info, err := decodeKEM(env.RecipientInfos[0])
	if err != nil {
		return nil, err
	}
	typ := pkcs7.OIDOtherRecipientInfoKEM
	mut(&env, &info, &typ)
	rv, err := encodeKEM(info, typ)
	if err != nil {
		return nil, err
	}
	env.RecipientInfos = []asn1.RawValue{rv}
	return encodeEnv(ci, env)
}

func parseOrErr(der []byte) (*pkcs7.PKCS7, error) {
	p7, err := pkcs7.Parse(der)
	if err != nil || p7 == nil {
		return nil, fmt.Errorf("harness: parse of its own message failed: %v", err)
	}
	return p7, nil
}

func kemSelect(sel byte) (alg int, cert *x509.Certificate, key crypto.PrivateKey, otherKey crypto.PrivateKey) {
	alg = pkcs7.EncryptionAlgorithmAES128CBC
	if sel&2 != 0 {
		alg = pkcs7.EncryptionAlgorithmAES256CBC
	}
	if sel&1 != 0 {
		return alg, kemCert1024, kem1024, nil
	}
	return alg, kemCert768, kem768, kem768b
}

// oracle returns the first violated expectation.
func oracle(decrypt decryptFn, data []byte) error {
	// ---- original relations (unchanged) on the raw DER ----
	if p7, err := pkcs7.Parse(data); err == nil && p7 != nil {
		a, errA := decrypt(p7, mine.cert, mine.key)
		b, errB := decrypt(p7, mine.cert, mine.key)
		if (errA == nil) != (errB == nil) || !bytes.Equal(a, b) {
			return fmt.Errorf("Decrypt not deterministic: err %v / %v, %d / %d bytes", errA, errB, len(a), len(b))
		}
		// wrong recipient must not yield the content of a message sealed for us
		if _, err := decrypt(p7, them.cert, them.key); err == nil && errA == nil && len(a) > 0 {
			return fmt.Errorf("two unrelated recipients both decrypted the same message")
		}
	}

	// ---- ETHARD2: constructed messages with known answers ----
	if len(data) == 0 {
		return nil
	}
	sel := data[0]
	content := data[1:]
	if len(content) > 300 {
		content = content[:300]
	}

	// RSA key transport, every content cipher
	alg := rsaAlgs[int(sel)%len(rsaAlgs)]
	der, err := encryptWith(alg, content, mine.cert)
	if err != nil {
		return fmt.Errorf("harness: Encrypt(alg %d): %v", alg, err)
	}
	p7, err := parseOrErr(der)
	if err != nil {
		return err
	}
	got, err := decrypt(p7, mine.cert, mine.key)
	if err != nil || !bytes.Equal(got, content) {
		return fmt.Errorf("RSA round trip (alg %d): err=%v, %d bytes back for %d in", alg, err, len(got), len(content))
	}
	// wrong recipient certificate/key: documented failure, no content
	if g, err := decrypt(p7, them.cert, them.key); err == nil || len(g) != 0 || !strings.Contains(err.Error(), "no enveloped recipient") {
		return fmt.Errorf("wrong recipient: want 'no enveloped recipient' error, got %v (%d bytes)", err, len(g))
	}
	// right certificate, wrong key: must fail, never return the content
	if g, err := decrypt(p7, mine.cert, them.key); err == nil && bytes.Equal(g, content) && len(content) > 0 {
		return fmt.Errorf("right cert with wrong private key returned the plaintext")
	}
	// nil certificate is reported, not dereferenced
	if _, err := decrypt(p7, nil, mine.key); err == nil || !strings.Contains(err.Error(), "nil") {
		return fmt.Errorf("nil recipient certificate: want an error mentioning nil, got %v", err)
	}
	// two recipients: both can decrypt
	der2, err := encryptWith(alg, content, them.cert, mine.cert)
	if err != nil {
		return fmt.Errorf("harness: Encrypt for two recipients: %v", err)
	}
	p72, err := parseOrErr(der2)
	if err != nil {
		return err
	}
	for _, r := range []pair{mine, them} {
		if g, err := decrypt(p72, r.cert, r.key); err != nil || !bytes.Equal(g, content) {
			return fmt.Errorf("two-recipient message: %v failed: %v", r.cert.Subject.CommonName, err)
		}
	}
	// a non-SEQUENCE entry in the recipient set is skipped (it sorts before our
	// SEQUENCE: universal INTEGER 0x02 < 0x30); a malformed SEQUENCE is an error.
	ci, env, err := decodeEnv(der)
	if err != nil {
		return err
	}
	skip := env
	skip.RecipientInfos = append([]asn1.RawValue{{FullBytes: []byte{0x02, 0x01, 0x05}}}, env.RecipientInfos...)
	dskip, err := encodeEnv(ci, skip)
	if err != nil {
		return fmt.Errorf("harness: %v", err)
	}
	pskip, err := parseOrErr(dskip)
	if err != nil {
		return err
	}
	if g, err := decrypt(pskip, mine.cert, mine.key); err != nil || !bytes.Equal(g, content) {
		return fmt.Errorf("non-sequence recipient entry not skipped: %v", err)
	}
	bad := env
	bad.RecipientInfos = []asn1.RawValue{{FullBytes: []byte{0x30, 0x03, 0x02, 0x01, 0x05}}}
	dbad, err := encodeEnv(ci, bad)
	if err != nil {
		return fmt.Errorf("harness: %v", err)
	}
	if pbad, err := pkcs7.Parse(dbad); err == nil && pbad != nil {
		if g, err := decrypt(pbad, mine.cert, mine.key); err == nil || len(g) != 0 || !strings.Contains(err.Error(), "malformed KeyTransRecipientInfo") {
			return fmt.Errorf("malformed KeyTransRecipientInfo: want that error, got %v", err)
		}
	}
	// not an enveloped message: documented sentinel
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return fmt.Errorf("harness: %v", err)
	}
	if err := sd.AddSigner(mine.cert, mine.key, pkcs7.SignerInfoConfig{}); err != nil {
		return fmt.Errorf("harness: %v", err)
	}
	sdDER, err := sd.Finish()
	if err != nil {
		return fmt.Errorf("harness: %v", err)
	}
	psd, err := parseOrErr(sdDER)
	if err != nil {
		return err
	}
	if g, err := decrypt(psd, mine.cert, mine.key); !errors.Is(err, pkcs7.ErrNotEncryptedContent) || len(g) != 0 {
		return fmt.Errorf("signed data: want ErrNotEncryptedContent, got %v", err)
	}
	// a key of an unsupported type
	if _, err := decrypt(p7, mine.cert, &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}); !errors.Is(err, pkcs7.ErrUnsupportedAlgorithm) {
		return fmt.Errorf("unsupported key type: want ErrUnsupportedAlgorithm, got %v", err)
	}

	// ---- ML-KEM key transport ----
	kalg, kcert, kkey, otherKey := kemSelect(sel >> 3)
	kder, err := encryptWith(kalg, content, kcert)
	if err != nil {
		return fmt.Errorf("harness: ML-KEM Encrypt: %v", err)
	}
	kp7, err := parseOrErr(kder)
	if err != nil {
		return err
	}
	if g, err := decrypt(kp7, kcert, kkey); err != nil || !bytes.Equal(g, content) {
		return fmt.Errorf("ML-KEM round trip: err=%v, %d bytes back for %d in", err, len(g), len(content))
	}
	if otherKey != nil {
		if g, err := decrypt(kp7, kcert, otherKey); err == nil {
			return fmt.Errorf("ML-KEM message decrypted with another key (%d bytes)", len(g))
		}
	}
	// the ML-KEM message must not decrypt with an RSA key or another certificate
	if _, err := decrypt(kp7, kcert, mine.key); err == nil {
		return fmt.Errorf("ML-KEM message decrypted with an RSA key")
	}
	if _, err := decrypt(kp7, kemCert768b, kem768b); err == nil || !strings.Contains(err.Error(), "no enveloped recipient") {
		return fmt.Errorf("ML-KEM, other recipient certificate: want 'no enveloped recipient', got %v", err)
	}
	// RSA-enveloped message with an ML-KEM key: version is not 3
	if _, err := decrypt(p7, kcert, kkey); err == nil || !strings.Contains(err.Error(), "version 3") {
		return fmt.Errorf("RSA envelope with ML-KEM key: want the version-3 error, got %v", err)
	}
	// structural tampering: each must be rejected
	tampers := []struct {
		name string
		mut  func(env *envT, info *kemInfoT, typ *asn1.ObjectIdentifier)
	}{
		{"envelope version 0", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) { e.Version = 0 }},
		{"envelope version 2", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) { e.Version = 2 }},
		{"kem info version 1", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) { i.Version = 1 }},
		{"kem algorithm swapped", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) {
			if kcert == kemCert1024 {
				i.KEM.Algorithm = pkcs7.OIDKeyAlgorithmMLKEM768
			} else {
				i.KEM.Algorithm = pkcs7.OIDKeyAlgorithmMLKEM1024
			}
		}},
		{"kem parameters present", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) {
			i.KEM.Parameters = asn1.RawValue{Tag: asn1.TagNull, FullBytes: []byte{0x05, 0x00}}
		}},
		{"kdf parameters present", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) {
			i.KDF.Parameters = asn1.RawValue{Tag: asn1.TagNull, FullBytes: []byte{0x05, 0x00}}
		}},
		{"kdf algorithm", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) { i.KDF.Algorithm = pkcs7.OIDKeyWrapAES256 }},
		{"wrap algorithm", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) { i.Wrap.Algorithm = pkcs7.OIDKDFHKDFSHA256 }},
		{"wrap parameters present", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) {
			i.Wrap.Parameters = asn1.RawValue{Tag: asn1.TagNull, FullBytes: []byte{0x05, 0x00}}
		}},
		{"kek length 16", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) { i.KEKLength = 16 }},
		{"wrapped key damaged", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) {
			i.EncryptedKey = append([]byte{}, i.EncryptedKey...)
			i.EncryptedKey[0] ^= 0x80
		}},
		{"ciphertext damaged", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) {
			i.Ciphertext = append([]byte{}, i.Ciphertext...)
			i.Ciphertext[0] ^= 0x80
		}},
		{"recipient id for another cert", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) {
			i.RecipientID = asn1.RawValue{Class: 2, Tag: 0, Bytes: []byte("someone-else")}
		}},
		{"unknown other-recipient type", func(e *envT, i *kemInfoT, t *asn1.ObjectIdentifier) { *t = pkcs7.OIDKeyWrapAES256 }},
	}
	for _, tc := range tampers {
		td, err := tamperKEM(kder, tc.mut)
		if err != nil {
			return fmt.Errorf("harness: tamper %q: %v", tc.name, err)
		}
		tp, err := pkcs7.Parse(td)
		if err != nil || tp == nil {
			continue // not even parseable: nothing for Decrypt to do
		}
		if g, err := decrypt(tp, kcert, kkey); err == nil {
			return fmt.Errorf("ML-KEM envelope with %s was decrypted (%d bytes)", tc.name, len(g))
		}
	}
	// control for the tamper helper: an untouched re-encoding still decrypts
	if td, err := tamperKEM(kder, func(*envT, *kemInfoT, *asn1.ObjectIdentifier) {}); err != nil {
		return fmt.Errorf("harness: re-encode: %v", err)
	} else if tp, err := parseOrErr(td); err != nil {
		return err
	} else if g, err := decrypt(tp, kcert, kkey); err != nil || !bytes.Equal(g, content) {
		return fmt.Errorf("harness: untouched ML-KEM re-encoding no longer decrypts: %v", err)
	}
	return nil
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

// plantedBugs wraps the real Decrypt with one known defect each. The oracle
// must flag every one of them and must stay silent on the real library.
func plantedBugs() map[string]decryptFn {
	return map[string]decryptFn{
		"swallow-errors": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err != nil {
				return nil, nil
			}
			return b, nil
		},
		"reject-everything": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			return nil, errors.New("planted")
		},
		"truncated-output": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err == nil && len(b) > 0 {
				b = b[:len(b)-1]
			}
			return b, err
		},
		"unsupported-for-kem": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			if _, ok := k.(*rsa.PrivateKey); !ok {
				return nil, pkcs7.ErrUnsupportedAlgorithm
			}
			return p7.Decrypt(c, k)
		},
		"wrong-sentinel": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if errors.Is(err, pkcs7.ErrNotEncryptedContent) {
				return nil, errors.New("pkcs7: something else")
			}
			return b, err
		},
		// any recipient certificate selects our recipient entry
		"any-recipient-matches": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err != nil && strings.Contains(err.Error(), "no enveloped recipient") {
				return p7.Decrypt(mine.cert, mine.key)
			}
			return b, err
		},
		// version and structure errors of ML-KEM envelopes are ignored
		"swallow-kem-structure-errors": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err != nil {
				if _, isRSA := k.(*rsa.PrivateKey); !isRSA && !strings.Contains(err.Error(), "no enveloped recipient") {
					return []byte{0}, nil
				}
			}
			return b, err
		},
		"malformed-recipient-silenced": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err != nil && strings.Contains(err.Error(), "malformed KeyTransRecipientInfo") {
				return nil, errors.New("pkcs7: no enveloped recipient for provided certificate")
			}
			return b, err
		},
		"nil-cert-ignored": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			if c == nil {
				return nil, errors.New("pkcs7: planted: failure")
			}
			return p7.Decrypt(c, k)
		},
		"non-deterministic": func(p7 *pkcs7.PKCS7, c *x509.Certificate, k crypto.PrivateKey) ([]byte, error) {
			b, err := p7.Decrypt(c, k)
			if err == nil && len(b) > 0 {
				nondet++
				b = append([]byte{}, b...)
				b[0] ^= byte(nondet)
			}
			return b, err
		},
	}
}

var nondet int

func TestPositiveControl_PKCS7DecryptOracle(t *testing.T) {
	setup()
	inputs := [][]byte{{0x30, 0x00}, {0}}
	for sel := byte(0); sel < 32; sel++ {
		inputs = append(inputs, append([]byte{sel}, "payload"...))
	}
	if der, err := pkcs7.Encrypt([]byte("x"), []*x509.Certificate{mine.cert}); err == nil {
		inputs = append(inputs, der)
	}
	for _, in := range inputs {
		if err := oracle(realDecrypt, in); err != nil {
			t.Fatalf("oracle fails on the unchanged library for %.12x: %v", in, err)
		}
	}
	for name, bug := range plantedBugs() {
		caught := false
		for _, in := range inputs {
			if oracle(bug, in) != nil {
				caught = true
				break
			}
		}
		if !caught {
			t.Errorf("planted bug %q not caught by the oracle", name)
		}
	}
}
