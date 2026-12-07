// Package kinsibling is the sibling-entry-point differential pilot for
// getkin/kin-openapi v0.152.0 (Keyorix pin; test-only there, so findings are
// library-robustness defects, not Keyorix exposure).
//
// Idea: one operation reachable by two or more routes inside the library must
// give the same accept/reject decision (and, for loading, the same resolved
// document). A disagreement marks a missing check on one route. Candidates only:
// every disagreement is triaged by reading both routes before anything is
// recorded (see the pilot scope in the project docs).
//
// Route pairs:
//
//	LOAD   LoadFromData vs LoadFromFile vs LoadFromIoReader, same bytes
//	       (documents with internal $refs only; the file route sets a base path)
//	VISIT  Schema.VisitJSON default vs MultiErrors vs VisitAsRequest vs
//	       VisitAsResponse (schemas without readOnly/writeOnly: all four must agree)
//	J2020  Schema.VisitJSON legacy validator vs EnableJSONSchema2020 (the
//	       santhosh-tekuri-backed validator), on a plain schema subset
//
// Oracles never print input bytes; failures say the oracle name and the route.
package kinsibling

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"fuzzcorpus/fuzzguard"
)

const maxInput = 64 << 10

func guarded(t *testing.T, label string, n int, fn func()) {
	t.Helper()
	fuzzguard.FuzzGuard(t.Fatalf, label, func() {
		fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, label, n, 64<<20, 8<<10, fn)
	})
}

// ---- LOAD ------------------------------------------------------------------

type loadVerdict struct {
	loadOK, validOK bool
	canon           string
}

func verdictOf(doc *openapi3.T, err error) (v loadVerdict) {
	if err != nil || doc == nil {
		return v
	}
	v.loadOK = true
	v.validOK = doc.Validate(context.Background()) == nil
	if b, merr := json.Marshal(doc); merr == nil {
		v.canon = string(b)
	} else {
		v.canon = "marshal-error"
	}
	return v
}

// internalRefsOnly: the file route resolves relative refs against the file's
// directory, the data route has no base, so only documents whose every $ref is
// a local "#..." reference are comparable.
func internalRefsOnly(b []byte) bool {
	s := string(b)
	for i := 0; ; {
		j := strings.Index(s[i:], "$ref")
		if j < 0 {
			return true
		}
		k := i + j + 4
		for k < len(s) && strings.ContainsRune(" \t\r\n\"':", rune(s[k])) {
			k++
		}
		if k >= len(s) || s[k] != '#' {
			return false
		}
		i = k
	}
}

var loadRoutes = map[string]func(dir string, data []byte) (*openapi3.T, error){
	"data": func(_ string, data []byte) (*openapi3.T, error) {
		return openapi3.NewLoader().LoadFromData(data)
	},
	"file": func(dir string, data []byte) (*openapi3.T, error) {
		p := filepath.Join(dir, "spec.yaml")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			return nil, err
		}
		return openapi3.NewLoader().LoadFromFile(p)
	},
	"reader": func(_ string, data []byte) (*openapi3.T, error) {
		return openapi3.NewLoader().LoadFromIoReader(bytes.NewReader(data))
	},
}

// loadDisagreement returns "" or a description of the first disagreement.
func loadDisagreement(dir string, data []byte) string {
	var base loadVerdict
	var baseName string
	for _, name := range []string{"data", "file", "reader"} {
		doc, err := loadRoutes[name](dir, data)
		v := verdictOf(doc, err)
		if baseName == "" {
			base, baseName = v, name
			continue
		}
		switch {
		case v.loadOK != base.loadOK:
			return fmt.Sprintf("LOAD-ACCEPT: %s loadOK=%v, %s loadOK=%v", baseName, base.loadOK, name, v.loadOK)
		case v.loadOK && v.validOK != base.validOK:
			return fmt.Sprintf("LOAD-VALIDATE: %s valid=%v, %s valid=%v", baseName, base.validOK, name, v.validOK)
		case v.loadOK && v.canon != base.canon:
			return fmt.Sprintf("LOAD-STRUCTURE: %s and %s resolve to different documents", baseName, name)
		}
	}
	return ""
}

// ---- VISIT / J2020 ----------------------------------------------------------

// plainKeywords is the schema subset whose meaning is identical in OpenAPI 3.0
// and JSON Schema 2020-12: no nullable, no exclusive*, no formats, no
// readOnly/writeOnly, no $ref, no example/default. Anything else is skipped
// (a documented narrow gate, not a waiver of a finding).
var plainKeywords = map[string]bool{
	"type": true, "properties": true, "required": true, "items": true,
	"enum": true, "minimum": true, "maximum": true, "minLength": true,
	"maxLength": true, "minItems": true, "maxItems": true, "uniqueItems": true,
	"additionalProperties": true, "allOf": true, "anyOf": true, "oneOf": true, "not": true,
}

var plainTypes = map[string]bool{"string": true, "number": true, "integer": true, "boolean": true, "array": true, "object": true}

func plainSchema(v any, depth int, nodes *int) bool {
	*nodes++
	if depth > 6 || *nodes > 64 {
		return false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for k, val := range m {
		if !plainKeywords[k] {
			return false
		}
		switch k {
		case "type":
			s, ok := val.(string)
			if !ok || !plainTypes[s] {
				return false
			}
		case "properties":
			pm, ok := val.(map[string]any)
			if !ok {
				return false
			}
			for _, sub := range pm {
				if !plainSchema(sub, depth+1, nodes) {
					return false
				}
			}
		case "items", "not":
			if !plainSchema(val, depth+1, nodes) {
				return false
			}
		case "additionalProperties":
			if _, isBool := val.(bool); !isBool && !plainSchema(val, depth+1, nodes) {
				return false
			}
		case "allOf", "anyOf", "oneOf":
			arr, ok := val.([]any)
			if !ok || len(arr) == 0 {
				return false
			}
			for _, sub := range arr {
				if !plainSchema(sub, depth+1, nodes) {
					return false
				}
			}
		}
	}
	return true
}

// buildPlain returns a validated schema and the decoded instance, or ok=false
// when the pair is outside the comparable subset.
func buildPlain(schemaJSON, instJSON []byte) (s *openapi3.Schema, inst any, ok bool) {
	if len(schemaJSON)+len(instJSON) > maxInput {
		return nil, nil, false
	}
	var raw any
	if json.Unmarshal(schemaJSON, &raw) != nil {
		return nil, nil, false
	}
	nodes := 0
	if !plainSchema(raw, 0, &nodes) {
		return nil, nil, false
	}
	if json.Unmarshal(instJSON, &inst) != nil {
		return nil, nil, false
	}
	s = &openapi3.Schema{}
	if json.Unmarshal(schemaJSON, s) != nil {
		return nil, nil, false
	}
	if s.Validate(context.Background()) != nil {
		return nil, nil, false
	}
	return s, inst, true
}

var visitRoutes = []struct {
	name string
	opts []openapi3.SchemaValidationOption
}{
	{"default", nil},
	{"multi", []openapi3.SchemaValidationOption{openapi3.MultiErrors()}},
	{"asrequest", []openapi3.SchemaValidationOption{openapi3.VisitAsRequest()}},
	{"asresponse", []openapi3.SchemaValidationOption{openapi3.VisitAsResponse()}},
}

func visitDisagreement(s *openapi3.Schema, inst any) string {
	var base bool
	for i, r := range visitRoutes {
		ok := s.VisitJSON(inst, r.opts...) == nil
		if i == 0 {
			base = ok
			continue
		}
		if ok != base {
			return fmt.Sprintf("VISIT: default accept=%v, %s accept=%v", base, r.name, ok)
		}
	}
	return ""
}

func j2020Disagreement(s *openapi3.Schema, inst any) string {
	legacy := s.VisitJSON(inst) == nil
	modern := s.VisitJSON(inst, openapi3.EnableJSONSchema2020()) == nil
	if legacy != modern {
		return fmt.Sprintf("J2020: legacy accept=%v, jsonschema2020 accept=%v", legacy, modern)
	}
	return ""
}

// ---- fuzz targets -----------------------------------------------------------

var loadSeeds = []string{
	`{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{}}`,
	"openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n  /a:\n    get:\n      responses:\n        '200':\n          description: ok\n          content:\n            application/json:\n              schema:\n                $ref: '#/components/schemas/A'\ncomponents:\n  schemas:\n    A:\n      type: object\n      properties:\n        id: {type: integer}\n",
	`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{},"components":{"schemas":{"S":{"type":"string","minLength":2}}}}`,
}

func FuzzKinSiblingLoad(f *testing.F) {
	for _, s := range loadSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxInput || !internalRefsOnly(data) {
			return
		}
		dir := t.TempDir()
		var d string
		guarded(t, "kin-openapi.load", len(data), func() { d = loadDisagreement(dir, data) })
		if d != "" && !waiversOff() && loadWaived(d) {
			return
		}
		if d != "" {
			t.Fatalf("%s", d)
		}
	})
}

var plainSeeds = [][2]string{
	{`{"type":"object","properties":{"a":{"type":"integer","minimum":1}},"required":["a"]}`, `{"a":3}`},
	{`{"type":"string","minLength":2,"maxLength":5}`, `"abc"`},
	{`{"type":"array","items":{"type":"number"},"minItems":1,"uniqueItems":true}`, `[1,2,3]`},
	{`{"anyOf":[{"type":"string"},{"type":"integer"}]}`, `7`},
	{`{"type":"object","additionalProperties":false,"properties":{"x":{"type":"boolean"}}}`, `{"x":true}`},
	{`{"type":"number","minimum":5}`, `1`},
	{`{"enum":["a","b",3]}`, `"b"`},
	{`{"oneOf":[{"type":"integer"},{"type":"number","minimum":0}]}`, `2`},
}

func FuzzKinSiblingVisit(f *testing.F) {
	for _, s := range plainSeeds {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, schemaJSON, instJSON []byte) {
		s, inst, ok := buildPlain(schemaJSON, instJSON)
		if !ok {
			return
		}
		var d string
		guarded(t, "kin-openapi.visit", len(schemaJSON)+len(instJSON), func() { d = visitDisagreement(s, inst) })
		if d != "" {
			t.Fatalf("%s", d)
		}
	})
}

func FuzzKinLegacyVs2020(f *testing.F) {
	for _, s := range plainSeeds {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, schemaJSON, instJSON []byte) {
		s, inst, ok := buildPlain(schemaJSON, instJSON)
		if !ok {
			return
		}
		var d string
		guarded(t, "kin-openapi.legacy-vs-2020", len(schemaJSON)+len(instJSON), func() { d = j2020Disagreement(s, inst) })
		if d != "" && !waiversOff() && j2020Waived(s, inst, d) {
			return
		}
		if d != "" {
			t.Fatalf("%s", d)
		}
	})
}

// Known-difference waivers: none yet. The first smoke run decides (see
// waivers.md). Each waiver added here needs a canary test that goes red when
// the difference stops reproducing.
func loadWaived(string) bool                         { return false }
func j2020Waived(*openapi3.Schema, any, string) bool { return false }
