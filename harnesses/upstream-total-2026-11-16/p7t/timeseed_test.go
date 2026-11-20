package pkcs7

import (
	"testing"
	"time"
)

func TestTimeSeed(t *testing.T) {
	st := time.Now()
	_ = parseStructuralSeeds(t)
	t.Logf("parseStructuralSeeds took %v", time.Since(st))
	st = time.Now()
	_ = seedSignedData(t)
	t.Logf("seedSignedData took %v", time.Since(st))
}
