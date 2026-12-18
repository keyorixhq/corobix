// Harness for pkcs7.PKCS7.VerifyWithOpts, written from the prepared input
// file only.
//
// Oracle: no panic for attacker-chosen DER and attacker-chosen
// x509.VerifyOptions fields (CurrentTime, KeyUsages, roots present or not).
// Relation from the doc comment: with Roots set the chain is checked too, so
// success with Roots implies success with empty options (signature only).
//
// ETHARD2 additions (mutation-health survivors, see ../../../ETHARD2-NOTE.md).
// The relation above compares two calls of the same code, so a defect that
// breaks both is invisible, and it never requires success. oracle() therefore
// also checks messages the harness signs itself against an independent model
// of the documented behaviour (doc comment of VerifyWithOpts): with Roots the
// chain is verified at opts.CurrentTime if set, otherwise at the signing-time
// authenticated attribute if present, otherwise at "now"; the signing time must
// lie in the signer certificate's validity; KeyUsages nil means "any". Cases:
// default signer, explicit signing time inside / outside the leaf window, no
// signing-time attribute, no authenticated attributes at all (SignWithoutAttr),
// certificate not in the message, tampered content, tampered signature,
// two signers (one expired), no signers. Digest mismatch must be a
// *MessageDigestMismatchError. The time argument mapping was also fixed (see
// atFrom): the unmodified harness shifted every time by >>2.
package h03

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
	"strings"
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

	// ETHARD2: leaf signers under the root; EKU codeSigning only, so a
	// verification that defaults to ServerAuth (x509's default for nil
	// KeyUsages) rejects them. leafA is valid for [winLo, winHi], leafB only
	// until leafBEnd (i.e. already expired "now").
	leafA, leafB       *x509.Certificate
	leafAKey, leafBKey *ecdsa.PrivateKey
)

const (
	winLo    = 1_700_000_000
	winHi    = 1_900_000_000
	leafBEnd = 1_750_000_000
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
		leafA, leafAKey = mkLeaf(10, "leafA", winLo, winHi)
		leafB, leafBKey = mkLeaf(11, "leafB", winLo, leafBEnd)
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

// atFrom maps 8 input bytes to CurrentTime. All-ones is the zero time.Time
// (the only value for which VerifyWithOpts takes its "no CurrentTime" branch);
// everything else is unix seconds in [0, 4e9). The unmodified harness used
// u>>2, which put every seed ~4x too early and made the zero time unreachable.
func atFrom(u uint64) time.Time {
	if u == ^uint64(0) {
		return time.Time{}
	}
	return time.Unix(int64(u%4_000_000_000), 0)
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
	// ETHARD2: constructed-case seeds (content only; the oracle signs it).
	// flags: bit0 Roots, bit1 KeyUsages=[Any], bit2 [CodeSigning], bit3 [ServerAuth].
	for _, flags := range []byte{0, 1, 3, 5, 9} {
		for _, at := range []int64{1_800_000_000, 1_000_000_000, 2_000_000_000, winLo, winHi, 1_740_000_000, 1_760_000_000, -1} {
			f.Add(enc(flags, at, []byte("payload")))
		}
	}
	f.Add(enc(1, 1_800_000_000, nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 9 {
			return
		}
		if err := oracle(realVerify, data); err != nil {
			t.Fatal(err)
		}
	})
}

type verifyFn func(p7 *pkcs7.PKCS7, opts x509.VerifyOptions) error

func realVerify(p7 *pkcs7.PKCS7, opts x509.VerifyOptions) error { return p7.VerifyWithOpts(opts) }

func optsFrom(flags byte, at time.Time) x509.VerifyOptions {
	o := x509.VerifyOptions{CurrentTime: at}
	if flags&1 != 0 {
		o.Roots = pool
	}
	switch {
	case flags&8 != 0:
		o.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case flags&4 != 0:
		o.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	case flags&2 != 0:
		o.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	return o
}

// sgn describes one signer of a constructed message and what the harness
// independently knows about it.
type sgn struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	st      int64 // signing-time attribute (unix s); -1: none; 0: default (= the moment of signing)
	noAttr  bool  // SignWithoutAttr: no authenticated attributes at all
	noCerts bool  // certificate not embedded
}

// built is a constructed message plus the per-signer facts the model needs.
type built struct {
	p7      *pkcs7.PKCS7
	signers []sgn
	st      []int64 // effective signing time per signer, -1 none
}

func build(content []byte, signers ...sgn) (*built, error) {
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, err
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	b := &built{signers: signers}
	for _, s := range signers {
		cfg := pkcs7.SignerInfoConfig{SkipCertificates: s.noCerts}
		eff := s.st
		switch {
		case s.noAttr:
			eff = -1
			if err := sd.SignWithoutAttr(s.cert, s.key, cfg); err != nil {
				return nil, err
			}
			if s.noCerts {
				return nil, errors.New("harness: noAttr+noCerts unsupported")
			}
		default:
			switch {
			case s.st < 0:
				cfg.SkipSigningTime = true
			case s.st > 0:
				cfg.ExtraSignedAttributes = []pkcs7.Attribute{{Type: pkcs7.OIDAttributeSigningTime, Value: time.Unix(s.st, 0).UTC()}}
			default:
				eff = time.Now().Unix()
			}
			if err := sd.AddSigner(s.cert, s.key, cfg); err != nil {
				return nil, err
			}
		}
		b.st = append(b.st, eff)
	}
	der, err := sd.Finish()
	if err != nil {
		return nil, err
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, err
	}
	b.p7 = p7
	return b, nil
}

// want is the independent model of VerifyWithOpts for valid signatures
// (documented behaviour, see the file comment).
func (b *built) want(opts x509.VerifyOptions, now time.Time) (ok bool, why string) {
	if len(b.signers) == 0 {
		return false, "no signers"
	}
	for i, s := range b.signers {
		if s.noCerts {
			return false, "certificate of signer not in the message"
		}
		nb, na := s.cert.NotBefore.Unix(), s.cert.NotAfter.Unix()
		st := b.st[i]
		if st >= 0 && (st < nb || st > na) {
			return false, fmt.Sprintf("signing time %d outside certificate validity [%d,%d]", st, nb, na)
		}
		if opts.Roots != nil {
			if len(opts.KeyUsages) == 1 && opts.KeyUsages[0] == x509.ExtKeyUsageServerAuth {
				return false, "certificate is not valid for serverAuth"
			}
			ct := now.Unix()
			switch {
			case !opts.CurrentTime.IsZero():
				ct = opts.CurrentTime.Unix()
			case st >= 0:
				ct = st
			}
			if ct < nb || ct > na {
				return false, fmt.Sprintf("chain time %d outside validity [%d,%d]", ct, nb, na)
			}
		}
	}
	return true, ""
}

// oracle returns the first violated expectation.
func oracle(verify verifyFn, data []byte) error {
	flags := data[0]
	at := atFrom(binary.BigEndian.Uint64(data[1:9]))
	opts := optsFrom(flags, at)
	// ---- original relation (unchanged) on the raw DER ----
	if p7, err := pkcs7.Parse(data[9:]); err == nil && p7 != nil {
		withOpts := verify(p7, opts)
		bare := verify(p7, x509.VerifyOptions{})
		if opts.Roots != nil && withOpts == nil && bare != nil {
			return fmt.Errorf("chain check passed but signature-only check failed: %v", bare)
		}
		if withOpts == nil && len(p7.Signers) == 0 {
			return fmt.Errorf("verification succeeded on a message without signers")
		}
	}

	// ---- constructed messages with known answers ----
	content := data[9:]
	if len(content) > 256 {
		content = content[:256]
	}
	now := time.Now()
	if !(now.Unix() > leafBEnd && now.Unix() < winHi) {
		return nil // clock outside the fixture's validity: expectations below would be wrong
	}
	A := sgn{cert: leafA, key: leafAKey}
	B := sgn{cert: leafB, key: leafBKey}
	cases := []struct {
		name    string
		signers []sgn
	}{
		{"default signer", []sgn{A}},
		{"signing time inside leafB window", []sgn{{cert: leafB, key: leafBKey, st: 1_720_000_000}}},
		{"signing time after leafB window", []sgn{{cert: leafB, key: leafBKey, st: 1_760_000_000}}},
		{"signing time before leaf window", []sgn{{cert: leafA, key: leafAKey, st: 1_600_000_000}}},
		{"signing time at leafA NotBefore", []sgn{{cert: leafA, key: leafAKey, st: winLo}}},
		{"signing time at leafA NotAfter", []sgn{{cert: leafA, key: leafAKey, st: winHi}}},
		{"no signing time, leafA", []sgn{{cert: leafA, key: leafAKey, st: -1}}},
		{"no signing time, leafB (expired now)", []sgn{{cert: leafB, key: leafBKey, st: -1}}},
		{"no authenticated attributes", []sgn{{cert: leafA, key: leafAKey, noAttr: true}}},
		{"certificate not embedded", []sgn{{cert: leafA, key: leafAKey, noCerts: true}}},
		{"two signers, second expired", []sgn{A, B}},
		{"two signers, both good", []sgn{A, {cert: leafA, key: leafAKey, st: winLo}}},
		{"no signers", nil},
	}
	for _, c := range cases {
		b, err := build(content, c.signers...)
		if err != nil {
			return fmt.Errorf("harness: build %q: %v", c.name, err)
		}
		wantOK, why := b.want(opts, now)
		err = verify(b.p7, opts)
		switch {
		case wantOK && err != nil:
			return fmt.Errorf("%s: rejected (flags=%d at=%v): %v", c.name, flags, at, err)
		case !wantOK && err == nil:
			return fmt.Errorf("%s: accepted (flags=%d at=%v) but expected failure: %s", c.name, flags, at, why)
		}
		if len(c.signers) == 0 {
			continue
		}
		// tampered content: never verifies, kind = digest mismatch (with attributes)
		// or a bad signature (without)
		tc := *b.p7
		tc.Content = append(append([]byte{}, b.p7.Content...), 'x')
		if err := verify(&tc, opts); err == nil {
			return fmt.Errorf("%s: tampered content accepted (flags=%d at=%v)", c.name, flags, at)
		} else if !c.signers[0].noAttr && !c.signers[0].noCerts && len(c.signers) == 1 {
			var mm *pkcs7.MessageDigestMismatchError
			if !errors.As(err, &mm) {
				return fmt.Errorf("%s: tampered content: want MessageDigestMismatchError, got %v", c.name, err)
			}
		}
		// tampered signature value (digest still matches): must fail
		ts := *b.p7
		ts.Signers = append(ts.Signers[:0:0], b.p7.Signers...)
		sig := append([]byte{}, ts.Signers[0].EncryptedDigest...)
		sig[len(sig)/2] ^= 0xff
		ts.Signers[0].EncryptedDigest = sig
		if err := verify(&ts, opts); err == nil {
			return fmt.Errorf("%s: tampered signature accepted (flags=%d at=%v)", c.name, flags, at)
		}
	}
	// the attributes of an attribute-signed message cannot just be dropped
	if b, err := build(content, A); err == nil {
		st := *b.p7
		st.Signers = append(st.Signers[:0:0], b.p7.Signers...)
		st.Signers[0].AuthenticatedAttributes = nil
		if err := verify(&st, opts); err == nil {
			return fmt.Errorf("signature over attributes accepted with the attributes removed (flags=%d at=%v)", flags, at)
		}
	}
	return nil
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

// plantedBugs wraps the real call with one known defect each. The oracle must
// flag every one of them and must stay silent on the real library.
func plantedBugs() map[string]verifyFn {
	swallow := func(substr string) verifyFn {
		return func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			err := p7.VerifyWithOpts(o)
			if err != nil && strings.Contains(err.Error(), substr) {
				return nil
			}
			return err
		}
	}
	return map[string]verifyFn{
		// the explicit time is ignored
		"ignore-time": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			o.CurrentTime = time.Time{}
			return p7.VerifyWithOpts(o)
		},
		// nil KeyUsages stays nil (x509 then requires serverAuth)
		"nil-usages-server-auth": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			if o.KeyUsages == nil {
				o.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			}
			return p7.VerifyWithOpts(o)
		},
		// explicit KeyUsages are overridden by "any"
		"usages-ignored": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			o.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
			return p7.VerifyWithOpts(o)
		},
		// roots are never used
		"roots-ignored": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			o.Roots = nil
			return p7.VerifyWithOpts(o)
		},
		// with no explicit time the chain is checked at "now" instead of the signing time
		"zero-time-uses-now": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			if o.CurrentTime.IsZero() {
				o.CurrentTime = time.Now()
			}
			return p7.VerifyWithOpts(o)
		},
		// a message without signers verifies
		"no-signers-ok": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			if len(p7.Signers) == 0 {
				return nil
			}
			return p7.VerifyWithOpts(o)
		},
		// only the first signer is checked
		"first-signer-only": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			q := *p7
			if len(q.Signers) > 1 {
				q.Signers = q.Signers[:1]
			}
			return q.VerifyWithOpts(o)
		},
		// errors on the zero-time / explicit-time paths are swallowed
		"swallow-zero-time-error": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			err := p7.VerifyWithOpts(o)
			if o.CurrentTime.IsZero() {
				return nil
			}
			return err
		},
		"swallow-attime-error": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			err := p7.VerifyWithOpts(o)
			if !o.CurrentTime.IsZero() {
				return nil
			}
			return err
		},
		// all signature errors (not chain / signing time ones) are swallowed
		"signature-not-checked": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			err := p7.VerifyWithOpts(o)
			if err != nil && !strings.Contains(err.Error(), "certificate chain") && !strings.Contains(err.Error(), "signing time") &&
				!strings.Contains(err.Error(), "signers") && !strings.Contains(err.Error(), "No certificate") {
				return nil
			}
			return err
		},
		"digest-mismatch-wrong-kind": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			err := p7.VerifyWithOpts(o)
			var mm *pkcs7.MessageDigestMismatchError
			if errors.As(err, &mm) {
				return errors.New("pkcs7: planted: bad digest")
			}
			return err
		},
		"missing-certificate-ok":   swallow("No certificate for signer"),
		"signing-time-not-checked": swallow("is outside of certificate validity"),
		"chain-errors-swallowed":   swallow("failed to verify certificate chain"),
		// without authenticated attributes the call fails
		"no-attributes-rejected": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			for _, s := range p7.Signers {
				if len(s.AuthenticatedAttributes) == 0 {
					return errors.New("planted")
				}
			}
			return p7.VerifyWithOpts(o)
		},
		// with Roots the call is LESS strict than without (relation)
		"roots-make-it-fail-less": func(p7 *pkcs7.PKCS7, o x509.VerifyOptions) error {
			if o.Roots == nil {
				return errors.New("planted")
			}
			return p7.VerifyWithOpts(o)
		},
	}
}

func TestPositiveControl_PKCS7VerifyOpts_Oracle(t *testing.T) {
	setup()
	der := signed([]byte("payload"))
	if der == nil {
		t.Fatal("could not build signed data")
	}
	var inputs [][]byte
	for _, flags := range []byte{0, 1, 3, 5, 9} {
		for _, at := range []int64{1_800_000_000, 1_000_000_000, 2_000_000_000, winLo, winHi, 1_740_000_000, 1_760_000_000, -1} {
			inputs = append(inputs, enc(flags, at, []byte("payload")))
		}
	}
	inputs = append(inputs, enc(1, 1_800_000_000, der), enc(1, 0, []byte{0x30, 0x00}))
	for _, in := range inputs {
		if err := oracle(realVerify, in); err != nil {
			t.Fatalf("oracle fails on the unchanged library for flags=%d: %v", in[0], err)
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
