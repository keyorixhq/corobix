// Fuzz harness for github.com/getkin/kin-openapi (pinned to keyorix's exact
// go.mod version, v0.149.0), one library pass in the "review-first-then-
// hammer" campaign applied across keyorix's direct dependencies.
//
// THREAT MODEL -- read before trusting any finding's severity here as high.
// Unlike the other targets in this package (SAML/JWT/WebAuthn/etree, which
// keyorix hands attacker-controlled bytes at runtime with no filter in
// front), kin-openapi in keyorix is genuinely build/test-time only:
//
//   - server/http/handlers/swagger.go's OpenAPISpec handler serves
//     openapi.yaml verbatim via a go:embed string -- it never parses the
//     file through kin-openapi at request time, so there is no live HTTP
//     path that feeds attacker bytes into openapi3.Loader or
//     openapi3filter.
//   - The only production import site is
//     server/http/handlers/contracttest, whose own doc.go says outright:
//     "This package is test-only infrastructure. Nothing in
//     server/http/handlers' production code imports it, so kin-openapi is
//     never linked into the keyorix-server binary." Confirmed independently
//     by `grep -rln kin-openapi` across keyorix's server/ and internal/
//     trees: the only non-test hits are contracttest/{spec,harness,checks,
//     doc}.go, and a repo-wide grep for LoadFromData/LoadFromFile/
//     LoadFromURI/openapi3.NewLoader turns up nothing outside that same
//     package. A further grep for multipart/FormFile/spec-upload handlers
//     under server/http/handlers found no admin endpoint that accepts an
//     externally-supplied OpenAPI or JSON-Schema document.
//   - contracttest.loadSpecFrom (spec.go) calls
//     openapi3.NewLoader().LoadFromFile(specPath) + doc.Validate(...) on
//     keyorix's OWN developer-authored openapi.yaml, read from a path
//     derived from runtime.Caller(0) -- not from any request. harness.go's
//     AssertOpenAPIResponse then runs openapi3filter.ValidateResponse
//     against HTTP responses recorded from keyorix's OWN test suite, again
//     not attacker input.
//
// This makes kin-openapi a legitimate LOW-PRIORITY diversity pick for this
// campaign, same reasoning already applied to pgx and protobuf: no
// genuinely attacker-reachable input path exists in keyorix today, but the
// library still parses structurally adversarial input (a hostile spec
// author, or the library's own robustness) and a stack-exhaustion or panic
// bug in it could still degrade a CI/build machine running keyorix's own
// test suite, or bite a future feature that does load a foreign spec. Fuzz
// it as a library-in-isolation exercise, not as an attacker-facing keyorix
// surface, and report severity accordingly.
//
// Two targets:
//
//   - FuzzKinOpenAPILoadAndValidate mirrors contracttest/spec.go's exact
//     call shape: openapi3.NewLoader().LoadFromData(bytes) followed by
//     doc.Validate(loader.Context). This is the real, if test-time-only,
//     keyorix call path.
//   - FuzzKinOpenAPIVisitJSON mirrors contracttest/harness.go's
//     openapi3filter.ValidateResponse path one level down: a fixed,
//     valid schema (pulled from keyorix's own openapi.yaml) validated
//     against fuzzed JSON body bytes via Schema.VisitJSON, the same
//     recursive data-validation kin-openapi's request/response filter
//     ultimately calls.
package libsfuzz

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
)

// maxFuzzInputBytes caps mutated corpus entries so a pathologically large
// input (e.g. the fuzzer inflating one of the deep-nesting seeds well
// beyond its already-adversarial starting depth) doesn't tank exec/sec by
// spending wall-clock time on ever-larger allocations instead of exploring
// new code paths. 8 MiB is generous relative to every seed below (the
// largest, a 20,000-level nesting chain, is well under 1 MiB).
const maxFuzzInputBytes = 8 * 1024 * 1024

// perIterationTimeout bounds a single Load+Validate or VisitJSON call. A
// genuine stack-exhaustion bug crashes the process outright (Go's runtime
// "goroutine stack exceeds ... limit" fatal error is not recoverable via
// recover() and is caught structurally by `go test -fuzz`'s own crash
// detection, no special-casing needed here). This timeout is for the
// OTHER hang shape: an unbounded loop or exponential blowup that never
// grows the stack past the limit but also never returns.
// 6s (not 3s) specifically to leave headroom for `go test -fuzz`'s default
// parallelism: this package's CPU-bound recursive-parse work contends for
// cores across GOMAXPROCS worker goroutines, and a depth-800 input measured
// at ~0.6s running alone was observed to exceed 3s under that contention
// during seed-corpus replay (see kinopenapi_fuzz_test.go's seed comment).
const perIterationTimeout = 6 * time.Second

// keyorixSeedSpecPath resolves testdata/kinopenapi_keyorix_seed.yaml
// relative to this source file, not the process's working directory, so it
// holds regardless of how `go test` is invoked. The file is a verbatim copy
// of keyorix's own server/http/handlers/openapi.yaml, copied in so this
// clone's positive-control seed doesn't depend on a sibling keyorix
// checkout being present on whatever machine replays the corpus.
func keyorixSeedSpecPath() string {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return ""
	}
	return filepath.Join(filepath.Dir(thisFile), "testdata", "kinopenapi_keyorix_seed.yaml")
}

const minimalValidSpecYAML = `
openapi: 3.0.3
info: {title: t, version: "1.0.0"}
paths:
  /ping:
    get:
      operationId: ping
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  status: {type: string}
`

// directSelfRefSpecYAML: a schema that is its own $ref target with nothing
// else in the document reachable from it. Distinct from the GHSA
// mh7x-f8wq-4jhx regression test upstream (A -> A/additionalProperties,
// a ref INTO a sibling field of the same schema) -- this is the plainer
// "A refs A directly" cycle shape.
const directSelfRefSpecYAML = `
openapi: 3.0.3
info: {title: t, version: "1.0.0"}
paths: {}
components:
  schemas:
    A:
      $ref: '#/components/schemas/A'
`

// mutualRefSpecYAML: A and B reference each other through a property, the
// classic two-node $ref cycle.
const mutualRefSpecYAML = `
openapi: 3.0.3
info: {title: t, version: "1.0.0"}
paths: {}
components:
  schemas:
    A:
      type: object
      properties:
        b:
          $ref: '#/components/schemas/B'
    B:
      type: object
      properties:
        a:
          $ref: '#/components/schemas/A'
`

// selfRefItemsSpecYAML: an array schema whose items is itself -- a cycle
// through "items" rather than through "properties", exercising a different
// walk in loader.resolveSchemaRef / schema.validate.
const selfRefItemsSpecYAML = `
openapi: 3.0.3
info: {title: t, version: "1.0.0"}
paths: {}
components:
  schemas:
    A:
      type: array
      items:
        $ref: '#/components/schemas/A'
`

// selfRefAllOfSpecYAML: a cycle through allOf, exercising the allOf
// composition-validation branch specifically (schema.go's visitedOneOf/
// visitedAnyOf/visitedAllOf logic sits right next to the recursion this
// walks through).
const selfRefAllOfSpecYAML = `
openapi: 3.0.3
info: {title: t, version: "1.0.0"}
paths: {}
components:
  schemas:
    A:
      allOf:
        - $ref: '#/components/schemas/A'
`

// contradictorySpecYAML bundles several individually-nonsensical-but-
// syntactically-legal schema keyword combinations into one document: a
// multipleOf of zero (schema.go's own comments say this used to divide by
// zero before a guard was added -- worth re-confirming the guard holds),
// a negative minItems/maxLength, exclusiveMinimum >= exclusiveMaximum,
// enum values that don't match the declared type, and a 3.0 document using
// a 3.1-only bare-boolean-schema-shaped additionalProperties value.
const contradictorySpecYAML = `
openapi: 3.0.3
info: {title: t, version: "1.0.0"}
paths: {}
components:
  schemas:
    ZeroMultiple:
      type: number
      multipleOf: 0
    NegMultiple:
      type: number
      multipleOf: -3
    NegBounds:
      type: string
      minLength: -5
      maxLength: -1
    InvertedExclusive:
      type: number
      exclusiveMinimum: 10
      exclusiveMaximum: 1
    TypeEnumMismatch:
      type: integer
      enum: ["not-an-integer", true, null]
    BareBooleanAP:
      type: object
      additionalProperties: false
`

// deeplyNestedItemsSpecJSON builds a JSON OpenAPI document whose single
// component schema is `depth` levels of {"type":"array","items": ...}
// nested around a leaf {"type":"string"} -- structurally valid at every
// level, and NOT a $ref cycle (each level is a distinct, non-shared *Schema
// object once unmarshalled), so the loader/validator's pointer-identity
// cycle detection (loader.visitedRefs, schema.validate's `stack
// []*Schema`) cannot short-circuit it. The only thing bounding recursion
// through this shape is call-stack depth. Built programmatically rather
// than as a literal so absurd depths (tens of thousands of levels) don't
// bloat the source file.
func deeplyNestedItemsSpecJSON(depth int) []byte {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.0.3","info":{"title":"t","version":"1.0.0"},"paths":{},"components":{"schemas":{"Deep":`)
	for i := 0; i < depth; i++ {
		b.WriteString(`{"type":"array","items":`)
	}
	b.WriteString(`{"type":"string"}`)
	for i := 0; i < depth; i++ {
		b.WriteString(`}`)
	}
	b.WriteString(`}}}}`)
	return []byte(b.String())
}

// deepAllOfChainJSON is deeplyNestedItemsSpecJSON's sibling for allOf
// composition instead of items nesting -- a different recursive branch in
// both the loader's ref-resolution walk and schema.validate.
func deepAllOfChainJSON(depth int) []byte {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.0.3","info":{"title":"t","version":"1.0.0"},"paths":{},"components":{"schemas":{"Deep":`)
	for i := 0; i < depth; i++ {
		b.WriteString(`{"allOf":[`)
	}
	b.WriteString(`{"type":"string"}`)
	for i := 0; i < depth; i++ {
		b.WriteString(`]}`)
	}
	b.WriteString(`}}}}`)
	return []byte(b.String())
}

// deepPropertiesChainJSON nests through named object properties ("p") depth
// levels deep -- a third recursive shape (object property descent) distinct
// from array-items and allOf.
func deepPropertiesChainJSON(depth int) []byte {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.0.3","info":{"title":"t","version":"1.0.0"},"paths":{},"components":{"schemas":{"Deep":`)
	for i := 0; i < depth; i++ {
		b.WriteString(`{"type":"object","properties":{"p":`)
	}
	b.WriteString(`{"type":"string"}`)
	for i := 0; i < depth; i++ {
		b.WriteString(`}}`)
	}
	b.WriteString(`}}}}`)
	return []byte(b.String())
}

// runWithTimeout runs fn on its own goroutine and fails t if fn either
// panics or does not return within perIterationTimeout. A genuine stack
// overflow bypasses recover() entirely and crashes the whole test process,
// which `go test -fuzz` detects and records as a crasher on its own --
// nothing here needs to special-case that. This wrapper is for ordinary
// panics (nil deref, index out of range, ...) and true hangs.
func runWithTimeout(t *testing.T, label string, inputLen int, fn func()) {
	t.Helper()
	type outcome struct {
		panicVal any
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- outcome{panicVal: r}
				return
			}
			done <- outcome{}
		}()
		fn()
	}()
	select {
	case o := <-done:
		if o.panicVal != nil {
			t.Fatalf("%s: panic on input (len=%d): %v", label, inputLen, o.panicVal)
		}
	case <-time.After(perIterationTimeout):
		t.Fatalf("%s: did not return within %s on input (len=%d) -- possible unbounded recursion/exponential blowup", label, perIterationTimeout, inputLen)
	}
}

// FuzzKinOpenAPILoadAndValidate mirrors contracttest/spec.go's loadSpecFrom
// exactly: openapi3.NewLoader().LoadFromData(data) then
// doc.Validate(loader.Context). This is keyorix's real (test-time-only)
// call shape for kin-openapi's document loader and validator.
func FuzzKinOpenAPILoadAndValidate(f *testing.F) {
	f.Add([]byte(minimalValidSpecYAML))
	if data, err := os.ReadFile(keyorixSeedSpecPath()); err == nil {
		f.Add(data)
	}
	f.Add([]byte(directSelfRefSpecYAML))
	f.Add([]byte(mutualRefSpecYAML))
	f.Add([]byte(selfRefItemsSpecYAML))
	f.Add([]byte(selfRefAllOfSpecYAML))
	f.Add([]byte(contradictorySpecYAML))
	// NOTE on depth choice: deeplyNestedItemsSpecJSON/deepAllOfChainJSON/
	// deepPropertiesChainJSON at depth 2000 were the ORIGINAL seeds used to
	// discover a confirmed quadratic-time (O(depth^2)) bug in kin-openapi's
	// Schema.UnmarshalJSON (schema.go ~line 729's extra, uncustomized
	// `json.Unmarshal(data, &x.Extensions)` re-parses the ENTIRE remaining
	// nested JSON text at every nesting level) -- see the harness's package
	// doc comment history / the research report for full root-cause
	// analysis and timing data (depth 2000 measured at ~3.49s, depth 5000 at
	// ~18.18s, scaling consistent with O(depth^2), bounded above by
	// encoding/json's and the yaml fallback's own max-nesting-depth guard of
	// 10000, which fails fast instead of hanging). That depth is DELIBERATELY
	// NOT kept as a live seed here: `go test -fuzz` replays every seed before
	// searching for new inputs and aborts the whole run on the first
	// failure, so a seed already known to exceed perIterationTimeout would
	// prevent the requested live fuzzing time budget from ever starting.
	// Depth 300 below stays comfortably under perIterationTimeout even under
	// `go test -fuzz`'s parallel baseline-coverage gathering (measured: depth
	// 800 alone takes ~0.6s single-threaded, but under fuzzing's default
	// parallelism -- one worker per GOMAXPROCS, all CPU-bound and competing
	// for cores -- the SAME depth-800 input measured over 3s and tripped the
	// timeout during seed replay; depth 300 leaves enough headroom to
	// survive that contention) so seed replay completes and the live search
	// can run its full budget. depth 20000 is kept because it hits the
	// max-depth guard and returns a fast error rather than hanging.
	f.Add(deeplyNestedItemsSpecJSON(200))
	f.Add(deeplyNestedItemsSpecJSON(300))
	f.Add(deeplyNestedItemsSpecJSON(20000))
	f.Add(deepAllOfChainJSON(200))
	f.Add(deepAllOfChainJSON(300))
	f.Add(deepPropertiesChainJSON(200))
	f.Add(deepPropertiesChainJSON(300))
	f.Add([]byte(""))
	f.Add([]byte("not: [valid, yaml: {{{"))
	f.Add([]byte("{}"))
	f.Add([]byte("null"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxFuzzInputBytes {
			t.Skip()
		}
		runWithTimeout(t, "LoadFromData+Validate", len(data), func() {
			loader := openapi3.NewLoader()
			doc, err := loader.LoadFromData(data)
			if err != nil || doc == nil {
				return
			}
			_ = doc.Validate(loader.Context)
		})
	})
}

// responseBodySchema is a fixed, valid schema loaded once from keyorix's
// own openapi.yaml (the "SecretResponse"-shaped schema isn't guaranteed to
// exist by name across spec revisions, so this walks the loaded document
// for the first response schema it finds rather than hardcoding an
// operationId/path that could silently stop being exercised on an
// unrelated spec edit). Falls back to a small hand-written object schema
// if, for any reason, the seed spec can't be loaded or has no response
// schemas -- the fuzz target must still have a schema to fuzz against.
var responseBodySchema = loadResponseBodySchemaForFuzzing()

func loadResponseBodySchemaForFuzzing() *openapi3.Schema {
	fallback := openapi3.NewObjectSchema().
		WithProperty("id", openapi3.NewStringSchema()).
		WithProperty("count", openapi3.NewIntegerSchema()).
		WithProperty("tags", openapi3.NewArraySchema().WithItems(openapi3.NewStringSchema()))

	data, err := os.ReadFile(keyorixSeedSpecPath())
	if err != nil {
		return fallback
	}
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromData(data)
	if err != nil || doc == nil {
		return fallback
	}
	if err := doc.Validate(loader.Context); err != nil {
		return fallback
	}
	for _, pathItem := range doc.Paths.Map() {
		for _, op := range pathItem.Operations() {
			if op.Responses == nil {
				continue
			}
			for _, respRef := range op.Responses.Map() {
				if respRef == nil || respRef.Value == nil {
					continue
				}
				mediaType := respRef.Value.Content.Get("application/json")
				if mediaType != nil && mediaType.Schema != nil && mediaType.Schema.Value != nil {
					return mediaType.Schema.Value
				}
			}
		}
	}
	return fallback
}

// FuzzKinOpenAPIVisitJSON mirrors contracttest/harness.go's
// AssertOpenAPIResponse one level down: a fixed, already-validated schema
// (pulled live from keyorix's own spec, matching what
// openapi3filter.ValidateResponse validates a real handler's response body
// against in every contracttest run) checked against fuzzed JSON body
// bytes via Schema.VisitJSON. Exercises the recursive data-validation path
// (visitedSchemas cycle guard, numeric multipleOf big.Rat arithmetic,
// string/array length checks) that ValidateResponse ultimately calls,
// without needing to fuzz the schema itself.
func FuzzKinOpenAPIVisitJSON(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"id":"x","count":1,"tags":["a","b"]}`))
	f.Add([]byte(`{"count":-99999999999999999999999999999999}`))
	f.Add([]byte(`[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]`))
	f.Add([]byte(strings.Repeat("[", 5000) + "1" + strings.Repeat("]", 5000)))
	f.Add([]byte(`{"count":1e400}`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxFuzzInputBytes {
			t.Skip()
		}
		runWithTimeout(t, "Schema.VisitJSON", len(data), func() {
			var value any
			if err := json.Unmarshal(data, &value); err != nil {
				return
			}
			_ = responseBodySchema.VisitJSON(value)
		})
	})
}
