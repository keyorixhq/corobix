package h

import (
	"bytes"
	"errors"
	"testing"

	"example.com/ops/lib"
)

var errBase = errors.New("base")

// FuzzKey checks the key path: it kills a Key that returns nothing.
func FuzzKey(f *testing.F) {
	f.Add("a", "b")
	f.Fuzz(func(t *testing.T, a, b string) {
		if got := lib.NewPosError(errBase, a, b).Key(); len(got) != 2 || got[0] != a {
			t.Fatalf("Key = %q", got)
		}
	})
}

// FuzzUnwrap only checks that something is wrapped: it misses a different error.
func FuzzUnwrap(f *testing.F) {
	f.Add("a")
	f.Fuzz(func(t *testing.T, a string) {
		if lib.NewPosError(errBase, a).Unwrap() == nil {
			t.Fatal("nothing wrapped")
		}
	})
}

// FuzzWithClaims checks the claims and not the counter.
func FuzzWithClaims(f *testing.F) {
	f.Add("c")
	f.Fuzz(func(t *testing.T, c string) {
		var r lib.Request
		lib.WithClaims(c)(&r)
		if r.Claims() != c {
			t.Fatalf("claims = %q", r.Claims())
		}
	})
}

// FuzzPush checks the depth and not the notes.
func FuzzPush(f *testing.F) {
	f.Add("a", "b")
	f.Fuzz(func(t *testing.T, a, b string) {
		var tr lib.Tracker
		tr.Push(a)
		tr.Push(b)
		if tr.Depth() != 2 {
			t.Fatalf("depth = %d", tr.Depth())
		}
	})
}

// FuzzMarshal checks the name and not the number.
func FuzzMarshal(f *testing.F) {
	f.Add("k", 1)
	f.Fuzz(func(t *testing.T, name string, v int) {
		if out := lib.Marshal(name, v); !bytes.HasPrefix(out, []byte(name+"=")) {
			t.Fatalf("Marshal = %q", out)
		}
	})
}
