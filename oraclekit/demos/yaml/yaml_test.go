// Package demo wires the oraclekit oracles to go.yaml.in/yaml/v4 through its
// public API only.
package demo

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/fuzz-harness/oraclekit"
	yaml "go.yaml.in/yaml/v4"
)

var seeds = []string{
	"a: 1\nb: two\nc: [1, 2, 3]\n",
	"list:\n  - x\n  - y: 1\n    z: 2\n",
	"s: \"quoted\\n\"\nn: null\nt: true\nf: 1.5\n",
	"anchors:\n  base: &b {k: v}\n  use: *b\n",
	"- 1\n- 2\n- 3\n",
	"a:\n  b:\n    c: d\n",
	"multi: |\n  line1\n  line2\n",
}

func decode(b []byte) (any, error) {
	var v any
	err := yaml.Unmarshal(b, &v)
	return v, err
}

// 5. METAMORPHIC: comments, document marker, CRLF, indentation, key order.
func FuzzMetamorphic(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := oraclekit.Metamorphic(decode, b, oraclekit.YAMLRewrites(), oraclekit.MetaOpts[any]{Equal: oraclekit.SameValue, OnlyValid: true}); err != nil {
			t.Fatalf("%v (input %d bytes)", err, len(b))
		}
	})
}

// 2. FIXPOINT: decode, encode, decode, encode.
func FuzzFixpoint(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	c := oraclekit.Codec[any]{
		Decode: decode,
		Encode: func(v any) ([]byte, error) { return yaml.Marshal(v) },
		Equal:  func(a, b any) bool { return oraclekit.SameValue(numNorm(a), numNorm(b)) },
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := oraclekit.Fixpoint(c, b).Err(); err != nil {
			t.Fatalf("%v (input %d bytes)", err, len(b))
		}
	})
}

// 1. DETERMINISM of map encoding.
func TestDeterminismMap(t *testing.T) {
	keys := []string{"zeta", "alpha", "mid", "Beta", "1", "10", "2", "é", "", "k k"}
	vals := make([]any, len(keys))
	for i := range vals {
		vals[i] = i
	}
	if err := oraclekit.DeterminismMap(func(m map[string]any) ([]byte, error) { return yaml.Marshal(m) }, keys, vals, 6, 20, 1); err != nil {
		t.Fatal(err)
	}
}

// 3. CHUNK INVARIANCE of the stream decoder; writer faults of the encoder.
func FuzzChunk(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	dec := func(r io.Reader) (any, error) {
		var v any
		err := yaml.NewDecoder(r).Decode(&v)
		return v, err
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := oraclekit.ChunkInvariance(dec, b, oraclekit.ChunkOpts[any]{Equal: oraclekit.SameValue, Seed: int64(len(b))}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestWriterFaults(t *testing.T) {
	v := map[string]any{"a": []int{1, 2, 3}, "b": "text", "c": 1.5}
	enc := func(w io.Writer) error {
		e := yaml.NewEncoder(w)
		if err := e.Encode(v); err != nil {
			return err
		}
		return e.Close()
	}
	if err := oraclekit.WriterFaults(enc); err != nil {
		t.Fatal(err)
	}
	if err := oraclekit.WriterFaultsSilentShort(enc); err != nil {
		t.Logf("HARDENING probe (contract-violating writer): %v", err)
	}
}

// 7. REPLAY of generated inputs with the generic oracles.
func TestReplay(t *testing.T) {
	dir := t.TempDir()
	for i, s := range seeds {
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("seed%02d", i)), []byte(s), 0o644)
	}
	for i := 1; i <= 60; i++ { // deeply nested flow sequences
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("nest%02d", i)), append(bytes.Repeat([]byte("["), i*20), bytes.Repeat([]byte("]"), i*20)...), 0o644)
	}
	rep, err := oraclekit.Replay(oraclekit.ReplayOpts{Dir: dir, Run: func(_ string, b []byte) error { _, err := decode(b); return err }})
	t.Logf("inputs=%d median=%v max=%v findings=%v", rep.Inputs, rep.Median, rep.Max, rep.Findings)
	if err != nil || rep.Err() != nil {
		t.Fatal(err, rep.Err())
	}
}

// numNorm folds every number to float64: a whole float such as 08 (not a valid
// octal, so resolved as a float) marshals as "8" and re-decodes as an int. The
// numeric value is stable, only the Go type moves; that is an artefact of
// untyped decoding, not a library defect.
func numNorm(v any) any {
	switch x := v.(type) {
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = numNorm(x[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = numNorm(e)
		}
		return out
	case map[any]any:
		out := make(map[any]any, len(x))
		for k, e := range x {
			out[numNorm(k)] = numNorm(e)
		}
		return out
	}
	return v
}
