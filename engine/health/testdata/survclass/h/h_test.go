package h

import (
	"testing"

	"example.com/sc/lib"
)

func FuzzClassify(f *testing.F) {
	f.Add(5, uint(3))
	f.Fuzz(func(t *testing.T, n int, u uint) { lib.Classify(n, u) })
}
