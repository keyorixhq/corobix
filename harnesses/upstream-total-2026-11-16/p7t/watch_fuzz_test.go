package pkcs7

import (
	"fmt"
	"testing"
	"time"
)

func FuzzWatch(f *testing.F) {
	for _, seed := range parseStructuralSeeds(f) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			der, err := ber2der(input)
			if err == nil {
				_, _ = ber2der(der)
			}
			_, _ = Parse(input)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			panic(fmt.Sprintf("WATCHDOG: slow/hang on input len=%d: %x", len(input), input))
		}
	})
}
