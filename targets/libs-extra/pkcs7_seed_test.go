package libsextra

import (
	"testing"

	"github.com/digitorus/pkcs7"
)

// TestPKCS7SignedDataSeedParses: the real SignedData seed must itself parse and verify,
// otherwise the seed would silently degrade back to the empty-content case.
func TestPKCS7SignedDataSeedParses(t *testing.T) {
	pkcs7SeedOnce.Do(func() { pkcs7SignedDataSeed = buildPKCS7SignedDataSeed() })
	if len(pkcs7SignedDataSeed) == 0 {
		t.Fatal("seed was not built")
	}
	p7, err := pkcs7.Parse(pkcs7SignedDataSeed)
	if err != nil {
		t.Fatalf("seed does not parse: %v", err)
	}
	if len(p7.Signers) != 1 {
		t.Fatalf("want 1 signer, got %d", len(p7.Signers))
	}
	if err := p7.Verify(); err != nil {
		t.Fatalf("seed does not verify: %v", err)
	}
}
