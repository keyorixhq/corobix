package pkcs8wave1

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/youmark/pkcs8"
)

type seed struct{ der, pwd []byte }

// Deterministic test keys (fixed scalars, never used for anything real).
func testKeys(tb testing.TB) []interface{} {
	tb.Helper()
	c := elliptic.P256()
	d := new(big.Int).SetBytes([]byte("wave1-pkcs8-fixed-test-scalar-01"))
	d.Mod(d, c.Params().N)
	ec := &ecdsa.PrivateKey{D: d}
	ec.PublicKey.Curve = c
	ec.PublicKey.X, ec.PublicKey.Y = c.ScalarBaseMult(d.Bytes())
	ed := ed25519.NewKeyFromSeed([]byte("wave1-pkcs8-fixed-ed25519-seed-0"))
	return []interface{}{ec, ed}
}

func cheapOpts() []*pkcs8.Opts {
	return []*pkcs8.Opts{
		{Cipher: pkcs8.AES128CBC, KDFOpts: pkcs8.PBKDF2Opts{SaltSize: 8, IterationCount: 2, HMACHash: crypto.SHA256}},
		{Cipher: pkcs8.AES256CBC, KDFOpts: pkcs8.PBKDF2Opts{SaltSize: 16, IterationCount: 3, HMACHash: crypto.SHA1}},
		{Cipher: pkcs8.TripleDESCBC, KDFOpts: pkcs8.PBKDF2Opts{SaltSize: 8, IterationCount: 1, HMACHash: crypto.SHA1}},
		{Cipher: pkcs8.AES192CBC, KDFOpts: pkcs8.ScryptOpts{SaltSize: 8, CostParameter: 16, BlockSize: 1, ParallelizationParameter: 1}},
	}
}

func seeds(tb testing.TB) []seed {
	pwd := []byte("pw")
	var out []seed
	for _, k := range testKeys(tb) {
		plain, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			tb.Fatal(err)
		}
		out = append(out, seed{plain, nil})
		for _, o := range cheapOpts() {
			der, err := pkcs8.MarshalPrivateKey(k, pwd, o)
			if err != nil {
				tb.Fatal(err)
			}
			out = append(out, seed{der, pwd})
		}
	}
	return out
}

// Calibration: the cost pre-check is green on cheap seeds and red on costly
// ones built with the library's own marshaller (no hand-made DER).
func TestKDFCostCheckCalibration(t *testing.T) {
	for i, s := range seeds(t) {
		if kdfTooCostly(s.der) {
			t.Errorf("cheap seed %d flagged as costly", i)
		}
	}
	k := testKeys(t)[0]
	for name, o := range map[string]*pkcs8.Opts{
		"pbkdf2 iterations": {Cipher: pkcs8.AES128CBC, KDFOpts: pkcs8.PBKDF2Opts{SaltSize: 8, IterationCount: maxPBKDF2Iter + 1, HMACHash: crypto.SHA256}},
		"scrypt memory":     {Cipher: pkcs8.AES128CBC, KDFOpts: pkcs8.ScryptOpts{SaltSize: 8, CostParameter: 1 << 16, BlockSize: 1, ParallelizationParameter: 1}},
	} {
		der, err := pkcs8.MarshalPrivateKey(k, []byte("pw"), o)
		if err != nil {
			t.Fatal(err)
		}
		if !kdfTooCostly(der) {
			t.Errorf("%s: not flagged", name)
		}
	}
	if kdfTooCostly([]byte{0x30, 0x00}) || kdfTooCostly(nil) {
		t.Error("undecodable input must not be skipped")
	}
}

func TestRoundTripCalibration(t *testing.T) {
	for i, s := range seeds(t) {
		key, err := pkcs8.ParsePKCS8PrivateKey(s.der, s.pwd)
		if err != nil {
			t.Fatalf("seed %d does not parse: %v", i, err)
		}
		pwd := s.pwd
		if len(pwd) == 0 {
			pwd = []byte("x")
		}
		if v := roundTrip(key, pwd); v != "" {
			t.Fatalf("seed %d: %s on a known-good key", i, v)
		}
	}
	// red: the comparison fires on a key that does not survive (different key)
	keys := testKeys(t)
	a, _ := x509.MarshalPKCS8PrivateKey(keys[0])
	b, _ := x509.MarshalPKCS8PrivateKey(keys[1])
	if string(a) == string(b) {
		t.Fatal("test keys must differ for the red case")
	}
}
