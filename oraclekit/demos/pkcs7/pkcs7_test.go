// Package demo wires the oraclekit oracles to digitorus/pkcs7 through its
// public API only.
package demo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	mrand "math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/keyorixhq/fuzz-harness/oraclekit"
)

func testCert(t testing.TB) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "oraclekit demo"},
		NotBefore: time.Unix(1_700_000_000, 0), NotAfter: time.Unix(2_000_000_000, 0),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

// 1. DETERMINISM of the degenerate-certificate container encoder.
func TestDeterminismDegenerate(t *testing.T) {
	c, _ := testCert(t)
	enc := func(v any) ([]byte, error) { return pkcs7.DegenerateCertificate(v.([]byte)) }
	if err := oraclekit.Determinism(enc, c.Raw, 20); err != nil {
		t.Fatal(err)
	}
}

// 7. REPLAY of Parse on a generated corpus: a valid signed message and
// single-byte mutations of it (the cheap generic oracles only; no fuzzing).
func TestReplayParse(t *testing.T) {
	c, key := testCert(t)
	sd, err := pkcs7.NewSignedData([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sd.AddSigner(c, key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	good, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "good"), good, 0o644)
	rng := mrand.New(mrand.NewSource(1))
	for i := 0; i < 300; i++ {
		m := append([]byte(nil), good...)
		m[rng.Intn(len(m))] ^= byte(1 + rng.Intn(255))
		if i%5 == 0 {
			m = m[:rng.Intn(len(m))]
		}
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("mut%03d", i)), m, 0o644)
	}
	rep, err := oraclekit.Replay(oraclekit.ReplayOpts{Dir: dir, Run: func(_ string, b []byte) error {
		p7, err := pkcs7.Parse(b)
		if err != nil {
			return err
		}
		return p7.Verify()
	}})
	t.Logf("inputs=%d median=%v max=%v findings=%v", rep.Inputs, rep.Median, rep.Max, rep.Findings)
	if err != nil || rep.Err() != nil {
		t.Fatal(err, rep.Err())
	}
}

// 6. Concurrent Parse+Verify of independent inputs through shared state.
func TestConcurrentParse(t *testing.T) {
	c, key := testCert(t)
	var in [][]byte
	for i := 0; i < 4; i++ {
		sd, _ := pkcs7.NewSignedData([]byte(fmt.Sprintf("payload-%d", i)))
		_ = sd.AddSigner(c, key, pkcs7.SignerInfoConfig{})
		b, err := sd.Finish()
		if err != nil {
			t.Fatal(err)
		}
		in = append(in, b)
	}
	err := oraclekit.Concurrent(8, 20, in, func(b []byte) (string, error) {
		p7, err := pkcs7.Parse(b)
		if err != nil {
			return "", err
		}
		return string(p7.Content), p7.Verify()
	})
	if err != nil {
		t.Fatal(err)
	}
}
