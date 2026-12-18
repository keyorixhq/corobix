// Harness for pkcs7.PKCS7.VerifyWithChainAtTime, written from the prepared
// input file only.
//
// Oracle: no panic on attacker-chosen DER and attacker-chosen time. Relation
// from the doc comment: with a truststore the call "also verifies the chain",
// so it is at least as strict as the same call with a nil truststore. If the
// chain-checked call succeeds, the nil-truststore call must succeed too.
//
// ETHARD1 additions (mutation-health survivors, see ../../../ETHARD1-NOTE.md).
// The relation above only compares two calls of the same code, so a change that
// makes both calls wrong together is invisible. oracle() therefore also checks
// against independent expectations built from known certificates: a chain
// root(no EKU) -> leaf (EKU codeSigning) signs the fuzz bytes, and the call
// must succeed exactly when `at` lies in the validity window; tampered content
// and a second, expired signer must fail at every `at` (including the zero
// time, which selects the "current time" branch); a message without signers
// must fail; any success is cross-checked with crypto/x509 directly.
package h02

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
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

	// ETHARD1: leaf signers under the root. Both carry EKU codeSigning only, so
	// a verification that defaults to ServerAuth (the x509 default when
	// KeyUsages is nil) rejects them.
	leafA, leafB       *x509.Certificate
	leafAKey, leafBKey *ecdsa.PrivateKey
)

const (
	winLo = 1_700_000_000 // validity of leafA and root: [winLo, winHi]
	winHi = 1_900_000_000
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
		leafA, leafAKey = mkLeaf(8, "leafA", winLo, winHi)
		leafB, leafBKey = mkLeaf(9, "leafB", winLo, 1_750_000_000) // already expired "now"
	})
}

func mkLeaf(serial int64, cn string, nb, na int64) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Unix(nb, 0),
		NotAfter:     time.Unix(na, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, cert, &k.PublicKey, key)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return c, k
}

func signedBy(content []byte, signers ...int) *pkcs7.PKCS7 {
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil
	}
	for _, s := range signers {
		c, k := leafA, leafAKey
		if s == 1 {
			c, k = leafB, leafBKey
		}
		if err := sd.AddSigner(c, k, pkcs7.SignerInfoConfig{}); err != nil {
			return nil
		}
	}
	der, err := sd.Finish()
	if err != nil {
		return nil
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil
	}
	return p7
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

// atFrom maps 8 input bytes to the time argument. All-ones is the zero
// time.Time (the only value for which VerifyWithOpts takes its "no CurrentTime"
// branch); everything else is unix seconds in [0, 4e9). The unmodified harness
// used u>>2, which put every seed ~4x too early (the "inside validity" seed
// was 1984) and made the zero time unreachable.
func atFrom(u uint64) time.Time {
	if u == ^uint64(0) {
		return time.Time{}
	}
	return time.Unix(int64(u%4_000_000_000), 0)
}

func FuzzPKCS7VerifyWithChainAtTime(f *testing.F) {
	setup()
	if der := signed([]byte("payload")); der != nil {
		f.Add(enc(1_800_000_000, der)) // inside validity
		f.Add(enc(1_000_000_000, der)) // before NotBefore
		f.Add(enc(2_000_000_000, der)) // after NotAfter
		f.Add(enc(-1, der))            // zero time.Time: "current time" branch
	}
	f.Add(enc(0, []byte{0x30, 0x00}))
	// constructed-case seeds: content only, one per time class
	for _, at := range []int64{1_800_000_000, 1_000_000_000, 2_000_000_000, winLo, winHi, -1} {
		f.Add(enc(at, []byte("payload")))
	}
	f.Add(enc(1_800_000_000, nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 8 {
			return
		}
		if err := oracle(realVerify, data); err != nil {
			t.Fatal(err)
		}
	})
}

type verifyFn func(p7 *pkcs7.PKCS7, roots *x509.CertPool, at time.Time) error

func realVerify(p7 *pkcs7.PKCS7, roots *x509.CertPool, at time.Time) error {
	return p7.VerifyWithChainAtTime(roots, at)
}

// oracle returns the first violated expectation.
func oracle(verify verifyFn, data []byte) error {
	at := atFrom(binary.BigEndian.Uint64(data[:8]))
	// ---- original relation (unchanged) on the raw DER ----
	if p7, err := pkcs7.Parse(data[8:]); err == nil && p7 != nil {
		withPool := verify(p7, pool, at)
		noPool := verify(p7, nil, at)
		if withPool == nil && noPool != nil {
			return fmt.Errorf("chain check passed but signature-only check failed: %v", noPool)
		}
		// ETHARD1: success needs a signer; and a chain-checked success at an
		// explicit time must be confirmed by crypto/x509 itself.
		if withPool == nil && len(p7.Signers) == 0 {
			return fmt.Errorf("verification succeeded on a message without signers")
		}
		if withPool == nil && !at.IsZero() && len(p7.Signers) == 1 {
			if ee := p7.GetOnlySigner(); ee == nil {
				return fmt.Errorf("verification succeeded but the signer certificate is not in the message")
			} else {
				inter := x509.NewCertPool()
				for _, c := range p7.Certificates {
					inter.AddCert(c)
				}
				if _, err := ee.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, CurrentTime: at,
					KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
					return fmt.Errorf("verification succeeded at %v but crypto/x509 rejects the chain: %v", at, err)
				}
			}
		}
	}

	// ---- constructed messages with known answers ----
	content := data[8:]
	if len(content) > 256 {
		content = content[:256]
	}
	inWin := !at.Before(time.Unix(winLo, 0)) && !at.After(time.Unix(winHi, 0))
	now := time.Now()
	nowOK := now.After(time.Unix(winLo, 0)) && now.Before(time.Unix(winHi, 0))

	good := signedBy(content, 0)
	if good == nil {
		return fmt.Errorf("harness could not build a signed message")
	}
	// the signer must be the leaf we signed with
	if so := good.GetOnlySigner(); so == nil || !so.Equal(leafA) {
		return fmt.Errorf("GetOnlySigner is not the signing leaf")
	}
	// with a truststore: success exactly inside the window (EKU is codeSigning,
	// the call documents no EKU restriction)
	err := verify(good, pool, at)
	switch {
	case at.IsZero():
		if nowOK && err != nil {
			return fmt.Errorf("zero time (=now, inside validity) rejected: %v", err)
		}
	case inWin && err != nil:
		return fmt.Errorf("valid signature/chain at %v rejected: %v", at, err)
	case !inWin && err == nil:
		return fmt.Errorf("chain accepted at %v outside [%d,%d]", at, winLo, winHi)
	}
	// without a truststore the chain is not checked, so time is irrelevant
	if nowOK {
		if err := verify(good, nil, at); err != nil {
			return fmt.Errorf("signature-only check rejected a good message at %v: %v", at, err)
		}
	}
	// tampered content must fail with and without truststore, at every time
	bad := signedBy(content, 0)
	bad.Content = append(append([]byte{}, bad.Content...), 'x')
	for _, p := range []*x509.CertPool{pool, nil} {
		if verify(bad, p, at) == nil {
			return fmt.Errorf("tampered content accepted (pool=%v at=%v)", p != nil, at)
		}
	}
	// two signers, second one's certificate was expired when it signed: must fail
	two := signedBy(content, 0, 1)
	if two == nil || len(two.Signers) != 2 {
		return fmt.Errorf("harness could not build a two-signer message")
	}
	if verify(two, pool, at) == nil || verify(two, nil, at) == nil {
		return fmt.Errorf("a message with an invalid second signer was accepted (at=%v)", at)
	}
	// no signers at all: must fail
	none := signedBy(content)
	if none == nil || len(none.Signers) != 0 {
		return fmt.Errorf("harness could not build a signer-less message")
	}
	if verify(none, pool, at) == nil || verify(none, nil, at) == nil {
		return fmt.Errorf("message without signers accepted (at=%v)", at)
	}
	return nil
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

// plantedBugs wraps the real call with one known defect each. The oracle must
// flag every one of them and must stay silent on the real library.
func plantedBugs() map[string]verifyFn {
	return map[string]verifyFn{
		// the explicit time is ignored (zero = current time)
		"ignore-time": func(p7 *pkcs7.PKCS7, r *x509.CertPool, at time.Time) error {
			return p7.VerifyWithChainAtTime(r, time.Time{})
		},
		// errors on the explicit-time path are swallowed
		"swallow-attime-error": func(p7 *pkcs7.PKCS7, r *x509.CertPool, at time.Time) error {
			err := p7.VerifyWithChainAtTime(r, at)
			if !at.IsZero() {
				return nil
			}
			return err
		},
		// errors on the zero-time path are swallowed
		"swallow-zero-time-error": func(p7 *pkcs7.PKCS7, r *x509.CertPool, at time.Time) error {
			err := p7.VerifyWithChainAtTime(r, at)
			if at.IsZero() {
				return nil
			}
			return err
		},
		// a message without signers verifies
		"no-signers-ok": func(p7 *pkcs7.PKCS7, r *x509.CertPool, at time.Time) error {
			if len(p7.Signers) == 0 {
				return nil
			}
			return p7.VerifyWithChainAtTime(r, at)
		},
		// extended key usage defaults to serverAuth
		"server-auth-only": func(p7 *pkcs7.PKCS7, r *x509.CertPool, at time.Time) error {
			inter := x509.NewCertPool()
			for _, c := range p7.Certificates {
				inter.AddCert(c)
			}
			return p7.VerifyWithOpts(x509.VerifyOptions{Roots: r, Intermediates: inter, CurrentTime: at,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		},
		// only the first signer is checked
		"first-signer-only": func(p7 *pkcs7.PKCS7, r *x509.CertPool, at time.Time) error {
			q := *p7
			if len(q.Signers) > 1 {
				q.Signers = q.Signers[:1]
			}
			return q.VerifyWithChainAtTime(r, at)
		},
		// without a truststore nothing is checked at all
		"nil-pool-checks-nothing": func(p7 *pkcs7.PKCS7, r *x509.CertPool, at time.Time) error {
			if r == nil {
				return nil
			}
			return p7.VerifyWithChainAtTime(r, at)
		},
		// the truststore makes the call LESS strict than without it (relation)
		"nil-pool-always-fails": func(p7 *pkcs7.PKCS7, r *x509.CertPool, at time.Time) error {
			if r == nil {
				return errors.New("planted")
			}
			return p7.VerifyWithChainAtTime(r, at)
		},
		// chain is never checked
		"chain-never-checked": func(p7 *pkcs7.PKCS7, r *x509.CertPool, at time.Time) error {
			return p7.VerifyWithChainAtTime(nil, at)
		},
	}
}

func TestPositiveControl_PKCS7VerifyOracle(t *testing.T) {
	setup()
	der := signed([]byte("payload"))
	if der == nil {
		t.Fatal("could not build signed data")
	}
	var inputs [][]byte
	for _, at := range []int64{1_800_000_000, 1_000_000_000, 2_000_000_000, -1} {
		inputs = append(inputs, enc(at, der), enc(at, []byte("payload")))
	}
	inputs = append(inputs, enc(0, []byte{0x30, 0x00}))
	for _, in := range inputs {
		if err := oracle(realVerify, in); err != nil {
			t.Fatalf("oracle fails on the unchanged library: %v", err)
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
