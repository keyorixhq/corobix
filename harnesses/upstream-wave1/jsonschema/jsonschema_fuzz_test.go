// Package jsonschemawave1 fuzzes two JSON Schema implementations:
//
//   - github.com/santhosh-tekuri/jsonschema/v6 v6.0.3 (Keyorix pin). NOT IN
//     SHIPPED BINARY: Keyorix links it only from internal/cryptoinventory
//     tests. Upstream findings still count and are labelled that way.
//   - github.com/google/jsonschema-go v0.4.3 (DashDiag pin), reached from
//     `dsd mcp` through modelcontextprotocol/go-sdk, which resolves tool
//     schemas with ResolveOptions{ValidateDefaults: true} and then validates
//     untrusted tool arguments (mcp/tool.go applySchema).
//
// Existing coverage this does not duplicate: dashdiag-libs FuzzMCPToolArguments
// drives fixed tool schemas through the MCP SDK. Neither library has public
// fuzz targets (scoring.tsv).
//
// Targets:
//
//	FuzzJSONSchemaV6CompileValidate   raw schema doc + raw instance; compile, validate
//	FuzzGoogleJSONSchemaResolveValidate  raw schema doc + raw instance; resolve, apply
//	                                  defaults (MCP path), validate
//	FuzzJSONSchemaDifferential        grammar-generated schema over a keyword subset
//	                                  both implement with the same 2020-12 meaning,
//	                                  plus a generated instance; both must agree
//
// Known-difference skip: only FuzzJSONSchemaDifferential skips schemas with a
// non-consuming $ref loop (google/jsonschema-go v0.4.4 returns an error for
// them, santhosh/jsonschema v6 reports them valid). The crash those loops
// caused on v0.4.3 (jsonschema-go-1, KFZ-2026-021) is fixed upstream
// (google/jsonschema-go#94, v0.4.4), so the google-only targets no longer skip
// them. See loopcheck_test.go for the narrow pre-check and reach_test.go for
// per-run skip accounting.
//
// Oracles: FuzzGuard (hang; $ref cycles and deep nesting are the point) and
// bounded allocation on all three; determinism (same verdict twice) on the
// single-library targets; accept/reject agreement on the differential target.
// A Go stack overflow is fatal, not recoverable: the fuzzer records the input
// when the worker dies.
package jsonschemawave1

import (
	"bytes"
	"encoding/json"
	"testing"

	gjs "github.com/google/jsonschema-go/jsonschema"
	sjs "github.com/santhosh-tekuri/jsonschema/v6"

	"fuzzcorpus/fuzzguard"
)

const (
	maxInput  = 4096
	schemaURL = "http://wave1.test/schema.json"
	draft2020 = "https://json-schema.org/draft/2020-12/schema"
)

func guarded(t *testing.T, label string, n int, fn func()) {
	t.Helper()
	fuzzguard.FuzzGuard(t.Fatalf, label, func() {
		fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, label, n, 32<<20, 8<<10, fn)
	})
}

// santhoshVerdict compiles schema and validates instance. compiled=false
// means the schema was rejected; valid is meaningful only when compiled.
func santhoshVerdict(schema, instance []byte) (compiled, valid, instanceOK bool) {
	doc, err := sjs.UnmarshalJSON(bytes.NewReader(schema))
	if err != nil {
		return false, false, false
	}
	c := sjs.NewCompiler()
	if err := c.AddResource(schemaURL, doc); err != nil {
		return false, false, false
	}
	sch, err := c.Compile(schemaURL)
	if err != nil {
		return false, false, false
	}
	inst, err := sjs.UnmarshalJSON(bytes.NewReader(instance))
	if err != nil {
		return true, false, false
	}
	return true, sch.Validate(inst) == nil, true
}

// googleVerdict mirrors the MCP SDK path: unmarshal into Schema, Resolve with
// ValidateDefaults, ApplyDefaults on object instances, Validate.
func googleVerdict(schema, instance []byte, applyDefaults bool) (compiled, valid, instanceOK bool) {
	var s gjs.Schema
	if err := json.Unmarshal(schema, &s); err != nil {
		return false, false, false
	}
	rs, err := s.Resolve(&gjs.ResolveOptions{ValidateDefaults: true})
	if err != nil {
		return false, false, false
	}
	var inst any
	if err := json.Unmarshal(instance, &inst); err != nil {
		return true, false, false
	}
	if m, ok := inst.(map[string]any); ok && applyDefaults {
		_ = rs.ApplyDefaults(&m)
		inst = m
	}
	return true, rs.Validate(inst) == nil, true
}

var rawSeeds = [][2]string{
	{`{"type":"object","properties":{"a":{"type":"integer"}},"required":["a"]}`, `{"a":1}`},
	{`{"$defs":{"n":{"type":"array","items":{"$ref":"#/$defs/n"}}},"$ref":"#/$defs/n"}`, `[[[[]]]]`},
	{`{"type":"string","pattern":"^(a+)+$"}`, `"aaaaaaaaaaaaaaaaaaaaaaaaaaaab"`},
	{`{"anyOf":[{"type":"string"},{"items":{"$ref":"#"}}]}`, `[["x"],[[1]]]`},
	{`{"properties":{"a":{"default":5,"type":"integer"}}}`, `{}`},
	{`{"uniqueItems":true}`, `[1,1.0]`},
	{`{"type":"integer","multipleOf":0.1}`, `0.30000000000000004`},
}

func FuzzJSONSchemaV6CompileValidate(f *testing.F) {
	for _, s := range rawSeeds {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, schema, instance []byte) {
		if len(schema)+len(instance) > maxInput {
			return
		}
		var c1, v1, c2, v2, ok1, ok2 bool
		guarded(t, "santhosh-tekuri/jsonschema/v6 compile+validate", len(schema)+len(instance), func() {
			c1, v1, ok1 = santhoshVerdict(schema, instance)
			c2, v2, ok2 = santhoshVerdict(schema, instance)
		})
		if c1 != c2 || ok1 != ok2 || (c1 && ok1 && v1 != v2) {
			t.Fatalf("NONDETERMINISTIC: same schema/instance gave different verdicts (compiled %v/%v valid %v/%v)", c1, c2, v1, v2)
		}
	})
}

func FuzzGoogleJSONSchemaResolveValidate(f *testing.F) {
	for _, s := range rawSeeds {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, schema, instance []byte) {
		if len(schema)+len(instance) > maxInput {
			return
		}
		var c1, v1, c2, v2, ok1, ok2 bool
		guarded(t, "google/jsonschema-go resolve+validate", len(schema)+len(instance), func() {
			c1, v1, ok1 = googleVerdict(schema, instance, true)
			c2, v2, ok2 = googleVerdict(schema, instance, true)
		})
		if c1 != c2 || ok1 != ok2 || (c1 && ok1 && v1 != v2) {
			t.Fatalf("NONDETERMINISTIC: same schema/instance gave different verdicts (resolved %v/%v valid %v/%v)", c1, c2, v1, v2)
		}
	})
}
