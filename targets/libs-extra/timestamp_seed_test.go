package libsextra

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
)

// tsaResponseSeeds builds a few well-formed, signed RFC3161 responses with the harness's
// throwaway RSA key (created in init() of the dsig harness, so this runs at fuzz-setup time,
// never at package-var-init time). Returns nil entries away on any construction error.
func tsaResponseSeeds() [][]byte {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "libs-extra test TSA"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &dsigKey.PublicKey, dsigKey)
	if err != nil {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	var out [][]byte
	for i, add := range []bool{false, true} {
		ts := &timestamp.Timestamp{
			HashAlgorithm:     crypto.SHA256,
			HashedMessage:     make([]byte, 32),
			Time:              time.Unix(1700000000, 0).UTC(),
			SerialNumber:      big.NewInt(int64(100 + i)),
			Policy:            []int{1, 2, 3, 4},
			AddTSACertificate: add,
		}
		if add {
			ts.Nonce = big.NewInt(42)
			ts.Accuracy = time.Second
			ts.Ordering = true
		}
		b, err := ts.CreateResponseWithOpts(cert, dsigKey, crypto.SHA256)
		if err == nil && len(b) > 0 {
			out = append(out, b)
		}
	}
	return out
}

// TestTSAResponseSeedsParse: every seed must itself parse, otherwise the seeds would
// silently degrade back to the trivial 3-byte case.
func TestTSAResponseSeedsParse(t *testing.T) {
	seeds := tsaResponseSeeds()
	if len(seeds) != 2 {
		t.Fatalf("want 2 seeds, got %d", len(seeds))
	}
	for i, b := range seeds {
		ts, err := timestamp.ParseResponse(b)
		if err != nil {
			t.Fatalf("seed %d does not parse: %v", i, err)
		}
		if ts.SerialNumber == nil || ts.HashAlgorithm != crypto.SHA256 {
			t.Fatalf("seed %d parsed to unexpected content: %+v", i, ts)
		}
	}
}
