package oraclekit

import (
	"fmt"
	"math/rand"
)

// DiffError reports the first position where two byte slices differ.
type DiffError struct {
	What    string // which run or permutation produced the second slice
	Offset  int    // first differing offset (the shorter length if one is a prefix)
	LenA    int
	LenB    int
	Context string
}

func (e *DiffError) Error() string {
	return fmt.Sprintf("%s: outputs differ at offset %d (len %d vs %d) %s", e.What, e.Offset, e.LenA, e.LenB, e.Context)
}

// FirstDiff returns the first offset where a and b differ, or -1 if equal.
func FirstDiff(a, b []byte) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	if len(a) != len(b) {
		return n
	}
	return -1
}

// EncodeFunc encodes v. Wire the library's encoder in one place.
type EncodeFunc func(v any) ([]byte, error)

// Determinism encodes v n times (n < 2 is treated as 2) and requires
// byte-identical output, reporting the first differing offset. An encode error
// must also repeat: the same error text every time, or the run is flagged.
//
// It does NOT verify that the output is correct, canonical, or decodable, only
// that it is stable within one process. Stability across processes, platforms
// or library versions is not covered (use Compare for versions). A value that
// holds a map is only a useful probe if the map has several keys; for maps
// whose keys collide after encoding use DeterminismMap.
func Determinism(enc EncodeFunc, v any, n int) error {
	if n < 2 {
		n = 2
	}
	first, err0 := enc(v)
	for i := 1; i < n; i++ {
		b, err := enc(v)
		if (err0 == nil) != (err == nil) || (err0 != nil && err0.Error() != err.Error()) {
			return fmt.Errorf("determinism: run %d error mismatch: first=%v, now=%v", i, err0, err)
		}
		if off := FirstDiff(first, b); off >= 0 {
			return &DiffError{What: fmt.Sprintf("determinism run %d", i), Offset: off, LenA: len(first), LenB: len(b)}
		}
	}
	return nil
}

// DeterminismMap builds a map from keys/vals in `perms` different insertion
// orders (the first is the given order, the second its reverse, the rest
// seeded shuffles) and encodes each map `repeat` times. All outputs must be
// byte-identical. keys must be pairwise distinct as Go values; distinct keys
// that the format encodes identically (colliding after encoding) are exactly
// the case this oracle is for: with different values the encoded bytes depend
// on map iteration order unless the encoder sorts or rejects.
//
// It does NOT verify that an encoder which is deterministic produces sorted or
// canonical output, and a deterministic error for every permutation counts as
// stable. Go randomises map iteration on every range, so a single permutation
// with repeat > 1 already catches iteration dependence; permutations add
// coverage of insertion-order-dependent layouts.
func DeterminismMap[K comparable, V any](enc func(map[K]V) ([]byte, error), keys []K, vals []V, perms, repeat int, seed int64) error {
	if len(keys) != len(vals) {
		return fmt.Errorf("determinism-map: %d keys but %d values", len(keys), len(vals))
	}
	if perms < 1 {
		perms = 1
	}
	if repeat < 1 {
		repeat = 1
	}
	rng := rand.New(rand.NewSource(seed))
	idx := make([]int, len(keys))
	var ref []byte
	var refErr error
	have := false
	for p := 0; p < perms; p++ {
		for i := range idx {
			idx[i] = i
		}
		switch p {
		case 0:
		case 1:
			for i, j := 0, len(idx)-1; i < j; i, j = i+1, j-1 {
				idx[i], idx[j] = idx[j], idx[i]
			}
		default:
			rng.Shuffle(len(idx), func(i, j int) { idx[i], idx[j] = idx[j], idx[i] })
		}
		m := make(map[K]V, len(keys))
		for _, i := range idx {
			m[keys[i]] = vals[i]
		}
		for r := 0; r < repeat; r++ {
			b, err := enc(m)
			if !have {
				ref, refErr, have = b, err, true
				continue
			}
			if (refErr == nil) != (err == nil) || (refErr != nil && refErr.Error() != err.Error()) {
				return fmt.Errorf("determinism-map: perm %d run %d error mismatch: first=%v, now=%v", p, r, refErr, err)
			}
			if off := FirstDiff(ref, b); off >= 0 {
				return &DiffError{What: fmt.Sprintf("determinism-map perm %d run %d", p, r), Offset: off, LenA: len(ref), LenB: len(b)}
			}
		}
	}
	return nil
}
