package oraclekit

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

// collidingEncode is the toy for a map whose keys collide after encoding
// (two keys that fold to the same text): the plant keeps whichever colliding
// key the map iteration reaches first.
func collidingEncode(sorted bool) func(map[string]int) ([]byte, error) {
	return func(m map[string]int) ([]byte, error) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		if sorted {
			sort.Strings(keys)
		}
		seen := map[string]int{}
		var order []string
		for _, k := range keys {
			f := strings.ToLower(k)
			if _, dup := seen[f]; dup {
				continue
			}
			seen[f] = m[k]
			order = append(order, f)
		}
		sort.Strings(order)
		var sb strings.Builder
		for _, f := range order {
			fmt.Fprintf(&sb, "%s=%d;", f, seen[f])
		}
		return []byte(sb.String()), nil
	}
}

func TestDeterminismMapRedGreen(t *testing.T) {
	keys, vals := []string{"A", "a", "b"}, []int{1, 2, 3}
	if err := DeterminismMap(collidingEncode(true), keys, vals, 4, 20, 1); err != nil {
		t.Fatalf("green (sorted keys) must pass: %v", err)
	}
	err := DeterminismMap(collidingEncode(false), keys, vals, 4, 50, 1)
	var de *DiffError
	if !errors.As(err, &de) {
		t.Fatalf("red (iteration-dependent encoder) must fail with a DiffError, got %v", err)
	}
	if de.Offset < 0 || de.Offset > de.LenA {
		t.Fatalf("offset %d out of range", de.Offset)
	}
}

func TestDeterminismSingleValue(t *testing.T) {
	good := func(v any) ([]byte, error) { return []byte(fmt.Sprint(v)), nil }
	if err := Determinism(good, 42, 5); err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	bad := func(v any) ([]byte, error) { return []byte(fmt.Sprintf("v%d-tail", n.Add(1))), nil }
	err := Determinism(bad, 42, 3)
	var de *DiffError
	if !errors.As(err, &de) || de.Offset != 1 {
		t.Fatalf("want DiffError at offset 1, got %v", err)
	}
	flaky := func(v any) ([]byte, error) {
		if n.Add(1)%2 == 0 {
			return nil, errors.New("boom")
		}
		return []byte("x"), nil
	}
	if err := Determinism(flaky, 1, 4); err == nil {
		t.Fatal("alternating error must be flagged")
	}
}

func TestFirstDiff(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"abc", "abc", -1}, {"abc", "abd", 2}, {"ab", "abc", 2}, {"", "", -1}, {"", "x", 0}} {
		if got := FirstDiff([]byte(c.a), []byte(c.b)); got != c.want {
			t.Errorf("FirstDiff(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}
