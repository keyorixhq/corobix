package pkcs7

import (
	"math/rand"
	"testing"
	"time"
)

func TestHuntHang(t *testing.T) {
	seeds := parseStructuralSeeds(t)
	rng := rand.New(rand.NewSource(1))
	deadline := time.Now().Add(40 * time.Second)
	n := 0
	for time.Now().Before(deadline) {
		s := seeds[rng.Intn(len(seeds))]
		b := make([]byte, len(s))
		copy(b, s)
		if len(b) > 0 {
			nm := 1 + rng.Intn(8)
			for i := 0; i < nm; i++ {
				b[rng.Intn(len(b))] = byte(rng.Intn(256))
			}
			if rng.Intn(4) == 0 && len(b) > 1 {
				b = b[:rng.Intn(len(b))]
			}
		}
		done := make(chan struct{})
		input := b
		go func() {
			defer close(done)
			der, err := ber2der(input)
			if err == nil {
				_, _ = ber2der(der)
			}
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("ber2der HANG/slow on input (len=%d): %x", len(input), input)
		}
		n++
	}
	t.Logf("ran %d mutations, no hang", n)
}
