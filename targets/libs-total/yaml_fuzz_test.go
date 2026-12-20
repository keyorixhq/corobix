// go.yaml.in/yaml/v4 — smallest working slice of the total-fuzzing lane: Unmarshal into
// any, Unmarshal into Node, and the multi-document Decoder. Remaining entry points are
// listed in README.md ("Not yet covered").
package libstotal

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"

	yaml "go.yaml.in/yaml/v4"
)

func yamlSeeds() [][]byte {
	s := []string{
		"a: 1\nb: [x, y, {c: d}]\n", "- 1\n- 2.5\n- true\n- ~\n- \"s\"\n", "--- \na\n--- \nb\n...\n",
		"&a [1, *a]\n", "a: &x 1\nb: *x\n", "k: |\n  lit\n  eral\nl: >\n  fol\n  ded\n",
		"? [a, b]\n: c\n", "!!binary aGVsbG8=\n", "!!set {a, b}\n", "<<: {a: 1}\nb: 2\n",
		"a: 0x1F\nb: 0o17\nc: 1e3\nd: .inf\ne: -.nan\n", "{a: 1, a: 2}\n", "\"\\u00e9\\x41\"\n", "[", "a: b: c\n", "\t- x\n",
	}
	out := make([][]byte, 0, len(s))
	for _, x := range s {
		out = append(out, []byte(x))
	}
	return out
}

func yamlGuarded(f *testing.F, dl func(*testing.T, func()), name string, body func(data []byte) string) {
	s := &seedSet{f: f}
	for _, b := range yamlSeeds() {
		s.add(b)
	}
	g := newGuard(f, name, s.all, func(b []byte) { _ = body(b) })
	f.Fuzz(func(t *testing.T, data []byte) {
		var verdict string
		c := g.measure(len(data), func() { dl(t, func() { verdict = body(data) }) })
		g.check(t, c)
		if verdict != "" {
			t.Fatalf("%s: %s", name, verdict)
		}
	})
}

// oracleYAMLRoundTrip: a document that decodes and re-encodes decodes again to an equal
// value. Does NOT verify scalar resolution against the YAML core schema, skips floats, documents using tags, anchors or aliases, and skips
// documents the encoder refuses.
func oracleYAMLRoundTrip(data []byte, dec func([]byte) (any, error), enc func(any) ([]byte, error)) string {
	v1, err := dec(data)
	if err != nil || hasFloat(v1) || bytes.ContainsAny(data, "!&*") {
		return ""
	}
	b, err := enc(v1)
	if err != nil {
		return ""
	}
	v2, err := dec(b)
	if err != nil {
		return fmt.Sprintf("encoder output does not decode: %v", err)
	}
	if canon(v1) != canon(v2) {
		return "decode(encode(decode(b))) differs from decode(b)"
	}
	return ""
}

// hasFloat reports documents holding a floating-point scalar; they are outside the
// round-trip oracle (see README "not verified").
func hasFloat(v any) bool {
	switch x := v.(type) {
	case float32, float64:
		return true
	case []any:
		for _, e := range x {
			if hasFloat(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if hasFloat(e) {
				return true
			}
		}
	case map[any]any:
		for k, e := range x {
			if hasFloat(k) || hasFloat(e) {
				return true
			}
		}
	}
	return false
}

func yamlDecode(b []byte) (any, error) { var v any; err := yaml.Unmarshal(b, &v); return v, err }

// FuzzYAMLUnmarshalAny — Unmarshal into any; round trip.
func FuzzYAMLUnmarshalAny(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	yamlGuarded(f, dl, "yaml-unmarshal-any", func(data []byte) string {
		return oracleYAMLRoundTrip(data, yamlDecode, yaml.Marshal)
	})
}

// FuzzYAMLNode — Unmarshal into a Node tree; the tree must re-encode without panic and,
// when it does, the output must decode. Does NOT verify node line/column metadata.
func FuzzYAMLNode(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	yamlGuarded(f, dl, "yaml-node", func(data []byte) string {
		var n yaml.Node
		if yaml.Unmarshal(data, &n) != nil {
			return ""
		}
		b, err := yaml.Marshal(&n)
		if err != nil {
			return ""
		}
		var again yaml.Node
		if err := yaml.Unmarshal(b, &again); err != nil {
			return fmt.Sprintf("re-encoded node tree does not decode: %v", err)
		}
		return ""
	})
}

const yamlMaxDocs = 32

func yamlDocs(r io.Reader) (docs []string, clean bool) {
	dec := yaml.NewDecoder(r)
	for len(docs) < yamlMaxDocs {
		var v any
		err := dec.Decode(&v)
		if err != nil {
			return docs, errors.Is(err, io.EOF)
		}
		docs = append(docs, canon(v))
	}
	return docs, true
}

// oracleYAMLChunkInvariance: the stream decoder gives the same documents and the same
// ending whether the reader returns the bytes whole or one at a time.
func oracleYAMLChunkInvariance(data []byte, read func(io.Reader) ([]string, bool), slow func(io.Reader) io.Reader) string {
	a, ac := read(bytes.NewReader(data))
	b, bc := read(slow(bytes.NewReader(data)))
	if fmt.Sprint(a, ac) != fmt.Sprint(b, bc) {
		return fmt.Sprintf("reader result depends on chunking: %v/%v vs %v/%v", a, ac, b, bc)
	}
	return ""
}

type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

// FuzzYAMLDecoderStream — chunk invariance of the multi-document Decoder.
func FuzzYAMLDecoderStream(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	yamlGuarded(f, dl, "yaml-decoder-stream", func(data []byte) string {
		return oracleYAMLChunkInvariance(data, yamlDocs, func(r io.Reader) io.Reader { return oneByte{r} })
	})
}

func TestYAMLOraclesCatchPlantedDefects(t *testing.T) {
	t.Run("roundtrip", func(t *testing.T) {
		lossy := func(any) ([]byte, error) { return []byte("[]\n"), nil }
		if oracleYAMLRoundTrip([]byte("a: 1\n"), yamlDecode, lossy) == "" {
			t.Fatal("an encoder that drops content was not reported")
		}
		if msg := oracleYAMLRoundTrip([]byte("a: [1, x, {b: ~}]\n"), yamlDecode, yaml.Marshal); msg != "" {
			t.Fatalf("real codec reported: %s", msg)
		}
	})
	t.Run("chunk-invariance", func(t *testing.T) {
		data := []byte("a: 1\n---\nb: 2\n")
		cutoff := func(r io.Reader) ([]string, bool) { // loses the tail when the reader is slow
			d, c := yamlDocs(r)
			if _, whole := r.(*bytes.Reader); !whole && len(d) > 1 {
				d = d[:1]
			}
			return d, c
		}
		if oracleYAMLChunkInvariance(data, cutoff, func(r io.Reader) io.Reader { return oneByte{r} }) == "" {
			t.Fatal("a reader whose result depends on chunking was not reported")
		}
		if msg := oracleYAMLChunkInvariance(data, yamlDocs, func(r io.Reader) io.Reader { return oneByte{r} }); msg != "" {
			t.Fatalf("real decoder reported: %s", msg)
		}
	})
}
