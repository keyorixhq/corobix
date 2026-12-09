package discover

import (
	"os"
	"path/filepath"
	"testing"
)

const stdTypesSrc = `package lib

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"time"
)

// Trust takes a certificate pool and a payload.
func Trust(pool *x509.CertPool, data []byte) error { return nil }

// Check takes one certificate.
func Check(c *x509.Certificate, data []byte) error { return nil }

// Wrap takes several certificates.
func Wrap(cs []*x509.Certificate, data []byte) error { return nil }

// Tag takes an object identifier.
func Tag(oid asn1.ObjectIdentifier, data []byte) error { return nil }

// Algo takes a named integer type of crypto/x509.
func Algo(a x509.SignatureAlgorithm, data []byte) error { return nil }

// WithKey takes a private key: key material is not something a generator makes up.
func WithKey(k crypto.PrivateKey, data []byte) error { return nil }

// At takes a time: not supported.
func At(t time.Time, data []byte) error { return nil }

// Opts takes a struct of another package: not supported.
func Opts(o x509.VerifyOptions, data []byte) error { return nil }
`

func TestStdlibParameterKinds(t *testing.T) {
	dir := t.TempDir()
	for n, s := range map[string]string{"go.mod": "module example.com/lib\n\ngo 1.22\n", "lib.go": stdTypesSrc} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scan(Options{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, tg := range res.Targets {
		if len(tg.Params) > 0 {
			kinds[tg.Name] = tg.Params[0].Kind
		}
	}
	want := map[string]string{"Trust": "certpool", "Check": "cert", "Wrap": "certs", "Tag": "oid", "Algo": "stdint"}
	for name, kind := range want {
		if kinds[name] != kind {
			t.Errorf("%s: first parameter kind %q, want %q (all: %v)", name, kinds[name], kind, kinds)
		}
	}
	for _, name := range []string{"WithKey", "At", "Opts"} {
		if _, ok := kinds[name]; ok {
			t.Errorf("%s must stay unfuzzable: its parameter has no generator", name)
		}
	}
	inv, err := BuildInventory(res, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := inv.Check(); err != nil {
		t.Errorf("inventory totals: %v", err)
	}
}
