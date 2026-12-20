// Package demo wires the oraclekit oracles to santhosh-tekuri/jsonschema/v6
// through its public API only.
package demo

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/keyorixhq/fuzz-harness/oraclekit"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaDoc = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "properties": {
    "name": {"type": "string", "minLength": 1},
    "age": {"type": "integer", "minimum": 0},
    "tags": {"type": "array", "items": {"type": "string"}, "uniqueItems": true}
  },
  "required": ["name"],
  "additionalProperties": true
}`

var seeds = []string{
	`{"name":"a","age":3,"tags":["x","y"]}`,
	`{"name":"","age":-1}`,
	`{"age":1}`,
	`[1,2,3]`,
	`{"name":"caf\u00e9","tags":["a","a"]}`,
	`{"name":"n","extra":{"k":[1,2.5,null,true]}}`,
	`  {"name" : "spaced" , "age" : 12 }  `,
}

func mustSchema(t testing.TB) *jsonschema.Schema {
	c := jsonschema.NewCompiler()
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(schemaDoc))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddResource("schema.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// validate: parse errors are errors, otherwise the verdict is valid/invalid.
func validate(s *jsonschema.Schema) func([]byte) (string, error) {
	return func(b []byte) (string, error) {
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			return "", err
		}
		if s.Validate(v) != nil {
			return "invalid", nil
		}
		return "valid", nil
	}
}

// 5. METAMORPHIC: neutral JSON rewrites must not change the verdict.
func FuzzMetamorphic(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	dec := validate(mustSchema(f))
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := oraclekit.Metamorphic(dec, b, oraclekit.JSONRewrites(), oraclekit.MetaOpts[string]{}); err != nil {
			t.Fatalf("%v (input %d bytes)", err, len(b))
		}
	})
}

// The caveated rewrite spells 12 as 12.0. The schema type "integer" accepts it
// by the JSON Schema specification, so this library is expected to agree.
func TestMetamorphicCaveated(t *testing.T) {
	dec := validate(mustSchema(t))
	for _, s := range seeds {
		if _, err := oraclekit.Metamorphic(dec, []byte(s), oraclekit.JSONRewritesCaveated(), oraclekit.MetaOpts[string]{}); err != nil {
			t.Errorf("%v", err)
		}
	}
}

// 3. CHUNK INVARIANCE of the reader-based JSON loader.
func FuzzChunk(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		dec := func(r io.Reader) (any, error) { return jsonschema.UnmarshalJSON(r) }
		if err := oraclekit.ChunkInvariance(dec, b, oraclekit.ChunkOpts[any]{Equal: oraclekit.SameValue, Seed: int64(len(b))}); err != nil {
			t.Fatal(err)
		}
	})
}

// 6. Concurrent use of one compiled schema (the package documents Schema as
// safe for concurrent validation).
func TestConcurrentValidate(t *testing.T) {
	dec := validate(mustSchema(t))
	var in [][]byte
	for _, s := range seeds {
		in = append(in, []byte(s))
	}
	if err := oraclekit.Concurrent(8, 40, in, dec); err != nil {
		t.Fatal(err)
	}
}
