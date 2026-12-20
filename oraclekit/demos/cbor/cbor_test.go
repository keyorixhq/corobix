// Package demo wires the oraclekit oracles to fxamacker/cbor, using only its
// public API. Each Fuzz target also runs its seeds under plain `go test`.
package demo

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/keyorixhq/fuzz-harness/oraclekit"
)

var seeds = [][]byte{
	{0xa2, 0x01, 0x02, 0x03, 0x04},                         // {1:2, 3:4}
	{0x83, 0x01, 0x02, 0x03},                               // [1,2,3]
	{0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x82, 0xf5, 0xf6}, // {"a":1,"b":[true,null]}
	{0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0},                   // 1.5
	{0x9f, 0x01, 0x02, 0xff},                               // indefinite array
	{0xc1, 0x1a, 0x51, 0x4b, 0x67, 0xb0},                   // tag 1 epoch time
	{0x44, 1, 2, 3, 4},                                     // byte string
}

func decMode(t testing.TB) cbor.DecMode {
	dm, err := cbor.DecOptions{DefaultMapType: reflect.TypeOf(map[any]any(nil))}.DecMode()
	if err != nil {
		t.Fatal(err)
	}
	return dm
}

func encMode(t testing.TB, o cbor.EncOptions) cbor.EncMode {
	em, err := o.EncMode()
	if err != nil {
		t.Fatal(err)
	}
	return em
}

var sameValue = oraclekit.SameValue

// 1. DETERMINISM. Keys 1 (int64) and 1 (uint64) are distinct Go map keys that
// encode to the same CBOR bytes.
func TestDeterminismCollidingKeys(t *testing.T) {
	for name, opts := range map[string]cbor.EncOptions{
		"canonical":          {Sort: cbor.SortCanonical},
		"core-deterministic": {Sort: cbor.SortCoreDeterministic},
		"length-first":       {Sort: cbor.SortLengthFirst},
		"bytewise-lexical":   {Sort: cbor.SortBytewiseLexical},
	} {
		em := encMode(t, opts)
		err := oraclekit.DeterminismMap(func(m map[any]string) ([]byte, error) { return em.Marshal(m) },
			[]any{int64(1), uint64(1), "x"}, []string{"a", "b", "c"}, 4, 40, 1)
		t.Logf("%-18s: %v", name, err)
	}
}

func FuzzDeterminism(f *testing.F) {
	for _, s := range seeds {
		f.Add(s)
	}
	em := encMode(f, cbor.EncOptions{Sort: cbor.SortCanonical})
	dm := decMode(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		var v any
		if dm.Unmarshal(b, &v) != nil {
			return
		}
		if err := oraclekit.Determinism(func(v any) ([]byte, error) { return em.Marshal(v) }, v, 6); err != nil {
			t.Fatalf("%v (input %d bytes)", err, len(b))
		}
	})
}

// 2. FIXPOINT with the canonical encoder.
func FuzzFixpoint(f *testing.F) {
	for _, s := range seeds {
		f.Add(s)
	}
	// BigIntConvertNone: the default (shortest) writes a big.Int that fits in
	// 64 bits as a plain integer, a documented conversion that the first fuzz
	// run found as a "defect" (classified: artefact of the wiring). The same
	// holds for time.Time without TimeTag (EncOptions.TimeTag).
	em := encMode(f, cbor.EncOptions{Sort: cbor.SortCanonical, BigIntConvert: cbor.BigIntConvertNone,
		Time: cbor.TimeUnixDynamic, TimeTag: cbor.EncTagRequired})
	dm := decMode(f)
	c := oraclekit.Codec[any]{
		Decode: func(b []byte) (any, error) { var v any; err := dm.Unmarshal(b, &v); return v, err },
		Encode: func(v any) ([]byte, error) { return em.Marshal(v) },
		Equal:  sameValue,
		// Documented conversion: time values are written at the precision of
		// the chosen EncOptions.Time mode (a 2 ns epoch float comes back as 0).
		Lossy: func(a, b any) bool { return strings.Contains(oraclekit.Render(a), "time:") },
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := oraclekit.Fixpoint(c, b).Err(); err != nil {
			t.Fatalf("%v (input %d bytes)", err, len(b))
		}
	})
}

// 3. CHUNK INVARIANCE of the stream decoder, and writer faults of the encoder.
func FuzzChunk(f *testing.F) {
	for _, s := range seeds {
		f.Add(s)
	}
	dm := decMode(f)
	dec := func(r io.Reader) (any, error) {
		var v any
		err := dm.NewDecoder(r).Decode(&v)
		return v, err
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := oraclekit.ChunkInvariance(dec, b, oraclekit.ChunkOpts[any]{Equal: sameValue, Seed: int64(len(b))}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestWriterFaults(t *testing.T) {
	em := encMode(t, cbor.EncOptions{Sort: cbor.SortCanonical})
	v := map[string]any{"a": []int{1, 2, 3}, "b": "text", "c": 1.5}
	if err := oraclekit.WriterFaults(func(w io.Writer) error { return em.NewEncoder(w).Encode(v) }); err != nil {
		t.Fatal(err)
	}
	// Hardening probe (non-gating): a writer that violates io.Writer by
	// reporting a short count with a nil error.
	if err := oraclekit.WriterFaultsSilentShort(func(w io.Writer) error { return em.NewEncoder(w).Encode(v) }); err != nil {
		t.Logf("HARDENING probe (contract-violating writer): %v", err)
	}
}

// 6. OPTION MATRIX over DecOptions, and concurrent use of one DecMode/EncMode
// (doc.go: "Modes ... are safe for concurrent use").
func TestOptionMatrix(t *testing.T) {
	axes := []oraclekit.Axis[cbor.DecOptions]{
		oraclekit.IntAxis("MaxNestedLevels", func(o *cbor.DecOptions, v int) { o.MaxNestedLevels = v }, 0, -1, 4, 5, 65535, 65536),
		oraclekit.IntAxis("MaxArrayElements", func(o *cbor.DecOptions, v int) { o.MaxArrayElements = v }, 0, -1, 16, 17, math.MaxInt32, math.MaxInt32+1),
		oraclekit.IntAxis("MaxMapPairs", func(o *cbor.DecOptions, v int) { o.MaxMapPairs = v }, 0, -1, 16, 17, math.MaxInt32, math.MaxInt32+1),
		oraclekit.IntAxis("DupMapKey", func(o *cbor.DecOptions, v int) { o.DupMapKey = cbor.DupMapKeyMode(v) }, 0, 1, 2),
		oraclekit.IntAxis("IndefLength", func(o *cbor.DecOptions, v int) { o.IndefLength = cbor.IndefLengthMode(v) }, 0, 1, 2),
	}
	built, rejected := 0, 0
	err := oraclekit.Enumerate(cbor.DecOptions{}, axes, 400, 1, func(label string, o cbor.DecOptions) error {
		dm, err := o.DecMode()
		if err != nil {
			rejected++ // an invalid option value is rejected with an error: fine
			return nil
		}
		built++
		for _, s := range seeds {
			var v any
			_ = dm.Unmarshal(s, &v) // must not panic; Enumerate recovers
		}
		return nil
	})
	t.Logf("built=%d rejected=%d", built, rejected)
	if err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentModes(t *testing.T) {
	dm := decMode(t)
	em := encMode(t, cbor.EncOptions{Sort: cbor.SortCanonical})
	err := oraclekit.Concurrent(8, 30, seeds, func(in []byte) (string, error) {
		var v any
		if err := dm.Unmarshal(in, &v); err != nil {
			return "", err
		}
		out, err := em.Marshal(v)
		return string(out), err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// 7. REPLAY of a corpus directory with the generic oracles.
func TestReplay(t *testing.T) {
	dir := t.TempDir()
	for i, s := range seeds {
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("seed%02d", i)), s, 0o644)
	}
	for i := 0; i < 60; i++ {
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("gen%02d", i)), bytes.Repeat([]byte{0x81}, i+1), 0o644) // nested arrays
	}
	dm := decMode(t)
	rep, err := oraclekit.Replay(oraclekit.ReplayOpts{Dir: dir, Run: func(_ string, b []byte) error {
		var v any
		return dm.Unmarshal(b, &v)
	}})
	t.Logf("inputs=%d median=%v max=%v findings=%v", rep.Inputs, rep.Median, rep.Max, rep.Findings)
	if err != nil || rep.Err() != nil {
		t.Fatal(err, rep.Err())
	}
}
