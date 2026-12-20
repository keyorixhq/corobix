package oraclekit

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
)

type opts struct {
	Depth  int
	Strict bool
	Name   string
}

func TestEnumerateFullProduct(t *testing.T) {
	axes := []Axis[opts]{
		IntAxis("Depth", func(o *opts, v int) { o.Depth = v }, 0, 1, -1),
		BoolAxis("Strict", func(o *opts, v bool) { o.Strict = v }),
	}
	seen := map[string]bool{}
	err := Enumerate(opts{Name: "base"}, axes, 0, 1, func(l string, o opts) error {
		seen[l] = true
		if o.Name != "base" {
			t.Errorf("base lost: %+v", o)
		}
		return nil
	})
	if err != nil || len(seen) != 6 {
		t.Fatalf("err=%v combos=%d", err, len(seen))
	}
}

func TestEnumerateSampledKeepsSingleAxisVariations(t *testing.T) {
	var axes []Axis[opts]
	axes = append(axes, IntAxis("Depth", func(o *opts, v int) { o.Depth = v }, IntExtremes...))
	axes = append(axes, BoolAxis("Strict", func(o *opts, v bool) { o.Strict = v }))
	for i := 0; i < 6; i++ {
		axes = append(axes, IntAxis("X", func(o *opts, v int) {}, IntExtremes...))
	}
	n := 0
	extremes := map[int]bool{}
	err := Enumerate(opts{}, axes, 40, 7, func(l string, o opts) error {
		n++
		extremes[o.Depth] = true
		return nil
	})
	if err != nil || n != 40 {
		t.Fatalf("err=%v n=%d", err, n)
	}
	if len(extremes) != len(IntExtremes) {
		t.Fatalf("not every Depth value was visited: %d", len(extremes))
	}
}

func TestEnumerateRedGreen(t *testing.T) {
	axes := []Axis[opts]{IntAxis("Depth", func(o *opts, v int) { o.Depth = v }, 1, 0)}
	// Plant: the library panics on Depth 0 instead of returning an error.
	plant := func(l string, o opts) error {
		if o.Depth == 0 {
			var m map[string]int
			m["x"] = 1 //nolint:staticcheck // the planted nil-map write is the point of the test
		}
		return nil
	}
	err := Enumerate(opts{}, axes, 0, 1, plant)
	if err == nil || !strings.Contains(err.Error(), "Depth=0") || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("red must name the combination, got %v", err)
	}
	fixed := func(l string, o opts) error {
		if o.Depth == 0 {
			return nil // the library rejects with an error: acceptable
		}
		return nil
	}
	if err := Enumerate(opts{}, axes, 0, 1, fixed); err != nil {
		t.Fatalf("green: %v", err)
	}
	if err := Enumerate(opts{}, []Axis[opts]{{Name: "empty"}}, 0, 1, fixed); err == nil {
		t.Fatal("empty axis must be an error")
	}
	if err := Enumerate(opts{}, axes, 0, 1, func(string, opts) error { return errors.New("bad") }); err == nil {
		t.Fatal("fn error must propagate")
	}
}

type safeCodec struct {
	mu   sync.Mutex
	last string
}

func (c *safeCodec) Do(in []byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last = string(in)
	return strings.ToUpper(c.last), nil
}

// logicallyRacy has no data race (each access holds the lock) but publishes a
// shared scratch value between two critical sections, which is the failure
// shape of an instance that keeps per-call state in the instance.
type logicallyRacy struct {
	mu  sync.Mutex
	cur string
}

func (c *logicallyRacy) Do(in []byte) (string, error) {
	c.mu.Lock()
	c.cur = string(in)
	c.mu.Unlock()
	runtime.Gosched()
	c.mu.Lock()
	out := strings.ToUpper(c.cur)
	c.mu.Unlock()
	return out, nil
}

func TestConcurrentRedGreen(t *testing.T) {
	inputs := [][]byte{[]byte("alpha"), []byte("beta"), []byte("gamma"), []byte("delta")}
	if err := Concurrent(8, 50, inputs, (&safeCodec{}).Do); err != nil {
		t.Fatalf("green: %v", err)
	}
	err := Concurrent(8, 200, inputs, (&logicallyRacy{}).Do)
	if err == nil || !strings.Contains(err.Error(), "sequential reference") {
		t.Fatalf("red (state kept in the shared instance) must fail, got %v", err)
	}
	err = Concurrent(4, 1, inputs, func(in []byte) (string, error) {
		if string(in) == "gamma" {
			panic("boom")
		}
		return "", nil
	})
	if err == nil {
		t.Fatal("a panic in a worker must be returned")
	}
}
