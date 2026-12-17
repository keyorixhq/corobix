package kinsibling

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"fuzzcorpus/fuzzguard"
	"fuzzcorpus/fuzzguard/cost"
)

// CPU-growth oracle for Schema.VisitJSON (legacy validator and the 2020
// validator). Scaling: the instance repeated k times inside an array, validated
// against {"type":"array","items":S}. The pair is built (outside the measured
// region) through the harness's own buildPlain, so only plain-subset schemas
// are used.

func FuzzKinVisitCost(f *testing.F) {
	for _, s := range plainSeeds {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, schemaJSON, instJSON []byte) {
		if len(schemaJSON) == 0 || len(instJSON) == 0 || len(schemaJSON) > 256 || len(instJSON) > 256 || !json.Valid(instJSON) {
			return
		}
		for _, kw := range []string{"$ref", "$id", "$anchor"} { // case-insensitive: see hasWrapSensitiveKeyword in ../jsonschema/cost_test.go
			if strings.Contains(strings.ToLower(string(schemaJSON)), kw) {
				return
			}
		}
		wrapped := []byte(`{"type":"array","items":` + string(schemaJSON) + `}`)
		type pair struct {
			s    *openapi3.Schema
			inst any
		}
		pairs := map[int]pair{}
		for _, k := range []int{1, 2, 4} {
			parts := make([]string, k)
			for i := range parts {
				parts[i] = string(instJSON)
			}
			s, inst, ok := buildPlain(wrapped, []byte("["+strings.Join(parts, ",")+"]"))
			if !ok {
				return
			}
			pairs[k] = pair{s, inst}
		}
		for _, v := range []struct {
			name string
			opts []openapi3.SchemaValidationOption
		}{{"legacy", nil}, {"2020", []openapi3.SchemaValidationOption{openapi3.EnableJSONSchema2020()}}} {
			v := v
			fuzzguard.FuzzGuard(t.Fatalf, "kin-openapi VisitJSON cost sweep", func() {
				cost.AssertNotSuperlinear(t.Errorf, "kin-openapi VisitJSON "+v.name, cost.Opts{},
					func(k int) { _ = pairs[k].s.VisitJSON(pairs[k].inst, v.opts...) })
			})
		}
	})
}
