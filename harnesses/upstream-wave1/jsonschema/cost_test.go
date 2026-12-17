package jsonschemawave1

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	sjs "github.com/santhosh-tekuri/jsonschema/v6"

	"fuzzcorpus/fuzzguard"
	"fuzzcorpus/fuzzguard/cost"
)

// Cost oracles for the two JSON Schema libraries.
//
// CPU: schema scaled as {"allOf":[S x k]} with the instance fixed, and instance
// scaled as [I x k] against {"type":"array","items":S}; compile and validate
// are both measured.
//
// NET: with the default configuration neither library may make an HTTP request
// for a fuzzed document's $ref / $schema; http.DefaultTransport is replaced by a
// recorder for the run.

const costCap = 256

func scaleSchema(s []byte, k int) []byte {
	parts := make([]string, k)
	for i := range parts {
		parts[i] = string(s)
	}
	return []byte(`{"allOf":[` + strings.Join(parts, ",") + `]}`)
}

func scaleInstance(i []byte, k int) []byte {
	parts := make([]string, k)
	for n := range parts {
		parts[n] = string(i)
	}
	return []byte(`[` + strings.Join(parts, ",") + `]`)
}

// hasWrapSensitiveKeyword reports a keyword whose meaning changes when the
// schema is wrapped in allOf x k. The match is case-insensitive: encoding/json
// folds key case when google/jsonschema-go decodes a schema, so "$reF":"#" is a
// reference to the root (the same folding as the "$REF" spelling of
// jsonschema-go-1). A case-sensitive filter let {"AnYOf":[{"items":{"$reF":"#"}}]}
// through, where "#" then meant the k-fold wrapper and the cost grew as
// k^depth: a harness artifact, not a library finding (found 2026-12-17).
func hasWrapSensitiveKeyword(schema []byte) bool {
	low := strings.ToLower(string(schema))
	for _, kw := range []string{"$ref", "$dynamicref", "$recursiveref", "$anchor", "$dynamicanchor", "$id"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func wrapItems(s []byte) []byte { return []byte(`{"type":"array","items":` + string(s) + `}`) }

func FuzzJSONSchemaCost(f *testing.F) {
	for _, s := range rawSeeds {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, schema, inst []byte) {
		if len(schema) == 0 || len(inst) == 0 || len(schema) > costCap || len(inst) > costCap || !json.Valid(schema) || !json.Valid(inst) {
			return
		}
		// Wrapping the schema changes what "#" and other references mean, so
		// cost would grow for a reason that is ours, not the library's.
		if hasWrapSensitiveKeyword(schema) {
			return
		}
		sch := map[int][]byte{1: scaleSchema(schema, 1), 2: scaleSchema(schema, 2), 4: scaleSchema(schema, 4)}
		ins := map[int][]byte{1: scaleInstance(inst, 1), 2: scaleInstance(inst, 2), 4: scaleInstance(inst, 4)}
		items := wrapItems(schema)
		libs := []struct {
			name string
			fn   func(schema, inst []byte)
		}{
			{"santhosh-tekuri/jsonschema/v6", func(s, i []byte) { santhoshVerdict(s, i) }},
			{"google/jsonschema-go", func(s, i []byte) { googleVerdict(s, i, false) }},
		}
		for _, l := range libs {
			l := l
			fuzzguard.FuzzGuard(t.Fatalf, l.name+" cost sweep", func() {
				cost.AssertNotSuperlinear(t.Errorf, l.name+" (schema x k)", cost.Opts{}, func(k int) { l.fn(sch[k], inst) })
				cost.AssertNotSuperlinear(t.Errorf, l.name+" (instance x k)", cost.Opts{}, func(k int) { l.fn(items, ins[k]) })
			})
		}
	})
}

var netSeeds = []string{
	`{"$ref":"http://ref.invalid/a.json"}`,
	`{"$ref":"https://ref.invalid/a.json#/x"}`,
	`{"$schema":"http://ref.invalid/meta.json","type":"string"}`,
	`{"$id":"http://ref.invalid/","properties":{"a":{"$ref":"b.json"}}}`,
	`{"$dynamicRef":"http://ref.invalid/d"}`,
	`{"type":"string"}`,
}

// FuzzJSONSchemaNoNetwork: default configuration must never fetch.
func FuzzJSONSchemaNoNetwork(f *testing.F) {
	for _, s := range netSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, schema []byte) {
		if len(schema) == 0 || len(schema) > costCap {
			return
		}
		rec := cost.NewNetRecorder()
		old := http.DefaultTransport
		http.DefaultTransport = rec
		defer func() { http.DefaultTransport = old }()
		fuzzguard.FuzzGuard(t.Fatalf, "jsonschema no-network", func() {
			santhoshVerdict(schema, []byte(`null`))
			googleVerdict(schema, []byte(`null`), false)
		})
		rec.AssertNoUnexpectedDial(t.Errorf, "jsonschema default configuration")
	})
}

// Planted defect for the wiring: a compiler whose loader fetches over HTTP
// must be recorded, so the oracle is known to see a real fetch on this path.
type httpGetLoader struct{}

func (httpGetLoader) Load(url string) (any, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return nil, nil
}

func TestCostNetPlantedFetchRecorded(t *testing.T) {
	rec := cost.NewNetRecorder()
	old := http.DefaultTransport
	http.DefaultTransport = rec
	defer func() { http.DefaultTransport = old }()
	c := sjs.NewCompiler()
	c.UseLoader(sjs.SchemeURLLoader{"http": httpGetLoader{}})
	doc, err := sjs.UnmarshalJSON(strings.NewReader(`{"$ref":"http://ref.invalid/a.json"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.AddResource(schemaURL, doc)
	_, _ = c.Compile(schemaURL)
	if len(rec.Unexpected()) == 0 {
		t.Fatal("planted HTTP fetch through a loader was not recorded")
	}
}
