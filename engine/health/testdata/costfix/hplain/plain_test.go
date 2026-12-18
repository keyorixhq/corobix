package hplain

import (
	"testing"

	"example.com/costfix/lib"
)

// FuzzScan has only a logic oracle (a value check): it must let every cost mutant survive.
func FuzzScan(f *testing.F) {
	f.Add([]byte("abxxx"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if got := lib.Scan(b); got < 0 || got > len(b) {
			t.Fatalf("Scan = %d for %d bytes", got, len(b))
		}
	})
}

func TestPlain(t *testing.T) {
	if lib.Scan([]byte("abxxx")) != 3 {
		t.Fatal("wrong count")
	}
}
