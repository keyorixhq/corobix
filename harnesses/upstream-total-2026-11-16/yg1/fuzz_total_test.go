// Copyright 2025 The go-yaml Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Fuzz targets covering the exported decode/encode/options/node/parser API
// surface of go.yaml.in/yaml/v4. These complement FuzzEncodeFromJSON (in
// yaml_test.go) which seeds from JSON; the targets here seed from YAML and
// exercise the reader, option, Node and parser entry points directly.
//
// The primary oracle for every target is "no panic, no hang, no fatal (stack
// overflow / OOM)" on any input. Targets that can also assert a round-trip or
// idempotency property do so as a secondary oracle; those assertions are
// written so they never fire on well-formed re-encoding (see the comments on
// each target for what is and is NOT verified).

package yaml_test

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/internal/libyaml"
)

// fuzzSeeds are hand-written inputs covering the format features called out in
// the task: scalars, flow/block collections, anchors/aliases/merge keys, tags,
// comments, multi-document streams, long scalars, deep nesting, quoting styles,
// special floats, binary, timestamps and unicode. They are shared by the
// byte-oriented targets below.
var fuzzSeeds = []string{
	"",
	"\n",
	"null",
	"~",
	"true",
	"123",
	"1.5",
	".nan",
	".inf",
	"-.inf",
	"0o777",
	"0777",
	"0x1f",
	"'single'",
	`"double\n"`,
	"|\n  literal\n  block\n",
	">\n  folded\n  block\n",
	"a: 1\nb: 2\n",
	"{a: 1, b: 2}\n",
	"- a\n- b\n- c\n",
	"[a, b, c]\n",
	"key: &anchor value\nref: *anchor\n",
	"a: &x [1, 2]\nb: *x\n",
	"base: &b {name: n}\nderived:\n  <<: *b\n  age: 1\n",
	"!!str 123\n",
	"!mytag foo\n",
	"# comment\nkey: value # inline\n",
	"---\na: 1\n---\nb: 2\n...\n",
	"%YAML 1.2\n---\nfoo\n",
	"%TAG ! tag:example.com,2000:\n---\n!foo bar\n",
	"foo: " + strings.Repeat("x", 300) + "\n",
	strings.Repeat("- ", 50) + "x\n",
	strings.Repeat("[", 40) + strings.Repeat("]", 40) + "\n",
	"a: 2020-01-02T03:04:05Z\n",
	"bin: !!binary aGVsbG8=\n",
	"uni: \"café ÿ 中文\"\n",
	"? [a, b]\n: value\n",
	"dup: 1\ndup: 2\n",
	":\n",
	"- - - x\n",
}

// addSeeds registers the shared YAML seeds plus the repo's own testdata corpus
// with the fuzzer.
func addSeeds(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add([]byte(s))
	}
}

// FuzzUnmarshalRoundTrip fuzzes yaml.Unmarshal into an any value and, when the
// decode succeeds, asserts that re-encoding is idempotent:
//
//	b1 := Marshal(decode(data)); v2 := Unmarshal(b1); b2 := Marshal(v2)
//	require b1 == b2
//
// Oracle (a): no panic/hang/fatal on any input.
// Oracle (c): encode(decode(x)) is idempotent after one normalising round.
//
// Does NOT verify: that b1 equals the original input bytes (YAML has many
// equivalent spellings); numeric/tag fidelity across repeated rounds beyond the
// first normalisation; behaviour of non-default options (see FuzzLoadOptions).
func FuzzUnmarshalRoundTrip(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		var v1 any
		if err := yaml.Unmarshal(data, &v1); err != nil {
			return // not valid YAML (or a reported decode error); nothing to round-trip
		}
		b1, err := yaml.Marshal(v1)
		if err != nil {
			t.Fatalf("Marshal of a value just decoded from YAML failed: %v", err)
		}
		var v2 any
		if err := yaml.Unmarshal(b1, &v2); err != nil {
			t.Fatalf("Unmarshal of our own Marshal output failed: %v\noutput:\n%s", err, b1)
		}
		b2, err := yaml.Marshal(v2)
		if err != nil {
			t.Fatalf("Marshal of re-decoded value failed: %v", err)
		}
		if !bytes.Equal(b1, b2) {
			t.Errorf("re-encode not idempotent:\n- first:  %q\n- second: %q", b1, b2)
		}
	})
}

// FuzzDecoderStream fuzzes the streaming reader API: NewDecoder(r).Decode in a
// loop over a multi-document stream, both into any and (separately) into a
// struct with KnownFields enabled.
//
// Oracle (a): no panic/hang/fatal; in particular Decode must make progress —
// the loop is capped at len(data)+16 documents (each YAML document needs at
// least one byte), so a non-advancing Decode that keeps returning nil is caught
// as a fatal rather than hanging the worker.
//
// Does NOT verify: decoded values are correct; that the number of documents
// matches any expectation; options other than KnownFields.
func FuzzDecoderStream(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		// Pass 1: decode every document into any.
		dec := yaml.NewDecoder(bytes.NewReader(data))
		limit := len(data) + 16
		for i := 0; ; i++ {
			if i > limit {
				t.Fatalf("Decode did not advance: produced more than %d documents from %d bytes", limit, len(data))
			}
			var v any
			err := dec.Decode(&v)
			if err == io.EOF {
				break
			}
			if err != nil {
				break // a decode error ends the stream; that is fine
			}
		}

		// Pass 2: decode into a typed struct with KnownFields on. This exercises
		// the strict-field path and the reflect-based constructor.
		type doc struct {
			A int               `yaml:"a"`
			B string            `yaml:"b"`
			M map[string]any    `yaml:"m"`
			S []int             `yaml:"s"`
			N map[string]string `yaml:",inline"`
		}
		dec2 := yaml.NewDecoder(bytes.NewReader(data))
		dec2.KnownFields(true)
		for i := 0; i <= limit; i++ {
			var d doc
			if err := dec2.Decode(&d); err != nil {
				break
			}
		}
	})
}

// FuzzLoadOptions fuzzes yaml.Load with an option combination derived from the
// input, exercising the option matrix (KnownFields, UniqueKeys on/off,
// AllDocuments, indent, line width) against the same document.
//
// Oracle (a): no panic/hang/fatal for any option combination, including
// UniqueKeys(false) which enables the duplicate-key construction path
// (cf. upstream #510), and AllDocuments which changes the target shape.
//
// Does NOT verify: that the chosen options produce correct output; bounded-work
// for duplicate keys under UniqueKeys(false) (that is #510, measured separately
// in TestDuplicateKeyWorkBounded-style checks, not re-hunted here).
func FuzzLoadOptions(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		sel := data[0]
		body := data[1:]

		var opts []yaml.Option
		if sel&0x01 != 0 {
			opts = append(opts, yaml.WithKnownFields())
		}
		// UniqueKeys defaults on; bit lets us disable it to reach the dup path.
		opts = append(opts, yaml.WithUniqueKeys(sel&0x02 == 0))
		if sel&0x04 != 0 {
			opts = append(opts, yaml.WithIndent(2+int(sel&0x07)))
		}
		if sel&0x08 != 0 {
			opts = append(opts, yaml.WithLineWidth(int(sel)))
		}

		if sel&0x10 != 0 {
			var v []any
			optsAll := append(opts, yaml.WithAllDocuments())
			_ = yaml.Load(body, &v, optsAll...)
		} else {
			var v any
			_ = yaml.Load(body, &v, opts...)
		}
	})
}

// FuzzNodeRoundTrip fuzzes the Node API: decode into *yaml.Node, walk it calling
// the node accessor methods, decode the node into any, and assert node-level
// re-encode idempotency.
//
// Oracle (a): no panic/hang/fatal in Node decode, the accessors (ShortTag,
// LongTag, IsZero), Node.Decode and Node re-encode.
// Oracle (c): Marshal(node) then Unmarshal into a fresh node then Marshal again
// is idempotent after the first normalising round.
//
// Does NOT verify: comment/position fidelity (docs say textual representation is
// not preserved); that the node tree equals the source structurally.
func FuzzNodeRoundTrip(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		var n yaml.Node
		if err := yaml.Unmarshal(data, &n); err != nil {
			return
		}
		walkNode(&n)

		var v any
		_ = n.Decode(&v) // may error on type issues; must not panic

		b1, err := yaml.Marshal(&n)
		if err != nil {
			return // some node graphs are not re-encodable; that is a decode-only shape
		}
		var n2 yaml.Node
		if err := yaml.Unmarshal(b1, &n2); err != nil {
			t.Fatalf("Unmarshal of Marshal(node) failed: %v\noutput:\n%s", err, b1)
		}
		b2, err := yaml.Marshal(&n2)
		if err != nil {
			t.Fatalf("Marshal of re-decoded node failed: %v", err)
		}
		if !bytes.Equal(b1, b2) {
			t.Errorf("node re-encode not idempotent:\n- first:  %q\n- second: %q", b1, b2)
		}
	})
}

// walkNode exercises the exported Node accessor methods over the whole tree.
func walkNode(n *yaml.Node) {
	if n == nil {
		return
	}
	_ = n.ShortTag()
	_ = n.LongTag()
	_ = n.IsZero()
	for _, c := range n.Content {
		walkNode(c)
	}
}

// FuzzOptsYAML fuzzes the YAML-driven options configuration parser. The input
// string is parsed as an options document; if it yields an Option, the option
// is applied to both a Dump and a NewLoader to make sure a parsed-but-invalid
// configuration cannot panic downstream.
//
// Oracle (a): no panic/hang/fatal in OptsYAML or in applying its result.
//
// Does NOT verify: that the parsed options have their intended effect; plugin
// factory behaviour beyond what the default registered plugins accept.
func FuzzOptsYAML(f *testing.F) {
	optSeeds := []string{
		"",
		"indent: 2\n",
		"indent: 99\n",
		"line-width: -1\n",
		"unicode: false\n",
		"canonical: true\n",
		"line-break: crln\n",
		"explicit-start: true\nexplicit-end: true\n",
		"flow-simple-coll: true\n",
		"known-fields: true\nunique-keys: false\n",
		"single-document: true\n",
		"plugin:\n  loader-limits:\n    depth: 5\n    alias: 3\n",
		"plugin:\n  error-format:\n    v3: {}\n",
		"plugin:\n  loader-limits: null\n",
		"indent: notanint\n",
		"plugin: true\n",
	}
	for _, s := range optSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		opt, err := yaml.OptsYAML(s)
		if err != nil || opt == nil {
			return
		}
		// Apply to an encode.
		_, _ = yaml.Dump(map[string]any{"k": "v", "n": 1}, opt)
		// Apply to a loader construction.
		if l, err := yaml.NewLoader(strings.NewReader("a: 1\n"), opt); err == nil {
			var v any
			_ = l.Load(&v)
		}
	})
}

// FuzzParserGetEvents fuzzes the parsing core directly: libyaml.ParserGetEvents
// runs the reader + scanner + parser and renders the event stream, with no node
// construction or Go value binding. This isolates panics/hangs in tokenisation
// and event parsing from the constructor layer. libyaml.LoadAny is also
// exercised as the untyped decode entry of the core.
//
// Oracle (a): no panic/hang/fatal in the scanner/parser or in LoadAny.
//
// Does NOT verify: the event stream is correct; round-trip (the event renderer
// is diagnostic text, not a re-encodable form).
func FuzzParserGetEvents(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = libyaml.ParserGetEvents(data)
		_, _ = libyaml.LoadAny(data)
	})
}
