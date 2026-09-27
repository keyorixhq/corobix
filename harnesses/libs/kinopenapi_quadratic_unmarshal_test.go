package libsfuzz

import (
	"os"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
)

// TestKinOpenAPIQuadraticUnmarshalTiming is a diagnostic, NOT a fuzz target
// and NOT part of the corpus in kinopenapi_fuzz_test.go. It reproduces and
// quantifies a confirmed algorithmic-complexity bug in kin-openapi v0.149.0
// found via the seed corpus in kinopenapi_fuzz_test.go: seeds at nesting
// depth 2000 (items/allOf/properties chains) each individually exceeded
// that harness's own 3s perIterationTimeout budget on first run.
//
// ROOT CAUSE (openapi3/schema.go, Schema.UnmarshalJSON, ~line 713-729):
//
//	func (schema *Schema) UnmarshalJSON(data []byte) error {
//	    ...
//	    var x SchemaBis
//	    if err := json.Unmarshal(data, &x); err != nil { ... }
//	    _ = json.Unmarshal(data, &x.Extensions)   // <-- the bug
//	    ...
//	}
//
// `data` here is the full raw JSON byte range for the schema node currently
// being decoded, which -- when a schema is nested inside another (via
// "items", "properties", "allOf", etc.) -- includes the ENTIRE remaining
// nested substructure below it. The first json.Unmarshal(data, &x) call
// costs O(size of data at this level), same as any ordinary recursive
// decode, and that part is fine on its own. But the SECOND call,
// json.Unmarshal(data, &x.Extensions), re-parses that exact same byte range
// a second time into a generic map -- and it does this at EVERY nesting
// level, each of which still covers all of its remaining descendants. For a
// linear nesting chain of depth d, the sizes covered by that second parse
// at each level sum to a triangular number, i.e. O(d^2) total work for a
// document whose own byte size is only O(d).
//
// This test measures wall-clock time for openapi3.NewLoader().
// LoadFromData(...) + doc.Validate(...) (kin-openapi's own recommended load
// path, and the exact call shape keyorix's server/http/handlers/
// contracttest/spec.go uses) across increasing depths of a single
// {"type":"array","items": ...} chain, and prints the ratio between
// consecutive doublings so the O(depth^2) scaling is visible directly in
// the test output rather than asserted as a brittle CI timing threshold
// (machine-dependent wall-clock bounds make poor pass/fail gates; this is
// evidence-gathering, not a regression gate).
//
// Skipped by default (each run over depth 5000 alone takes ~18s on the
// measurement machine, and the full set here takes on the order of a
// minute) -- set KINOPENAPI_QUADRATIC_TIMING=1 to run it.
//
// Confirmed practical impact: a single ~225KB crafted JSON document (a
// linear items-chain at depth ~9500, comfortably under the max-nesting-
// depth=10000 guard that both encoding/json and kin-openapi's YAML fallback
// enforce -- see TestKinOpenAPIMaxDepthGuardBoundary below) is enough to
// tie up one goroutine for well over a minute of CPU time in
// openapi3.Loader.LoadFromData/Document.Validate. Not attacker-reachable in
// keyorix today (see kinopenapi_fuzz_test.go's package doc comment for the
// full reachability analysis: kin-openapi only ever parses keyorix's own
// developer-authored openapi.yaml, at test time), but a real, demonstrable
// algorithmic-complexity defect in the library itself.
func TestKinOpenAPIQuadraticUnmarshalTiming(t *testing.T) {
	if os.Getenv("KINOPENAPI_QUADRATIC_TIMING") == "" {
		t.Skip("opt-in diagnostic: set KINOPENAPI_QUADRATIC_TIMING=1 to run (takes roughly a minute)")
	}

	depths := []int{500, 1000, 2000, 4000}
	var elapsed []time.Duration

	for _, depth := range depths {
		data := deeplyNestedItemsSpecJSON(depth)
		start := time.Now()
		loader := openapi3.NewLoader()
		doc, err := loader.LoadFromData(data)
		if err != nil {
			t.Fatalf("depth=%d: unexpected load error: %v", depth, err)
		}
		if verr := doc.Validate(loader.Context); verr != nil {
			t.Fatalf("depth=%d: unexpected validate error: %v", depth, verr)
		}
		d := time.Since(start)
		elapsed = append(elapsed, d)
		t.Logf("depth=%-5d document_bytes=%-8d elapsed=%s", depth, len(data), d)
	}

	for i := 1; i < len(elapsed); i++ {
		ratio := float64(elapsed[i]) / float64(elapsed[i-1])
		t.Logf("depth %d -> %d (2x): elapsed ratio = %.2fx (O(n^2) predicts ~4x)", depths[i-1], depths[i], ratio)
	}
}

// TestKinOpenAPIMaxDepthGuardBoundary confirms the upper bound that caps the
// quadratic-blowup window documented above: encoding/json's own built-in
// max-nesting-depth guard (and, independently, the yaml fallback's
// equivalent guard) rejects a document nested 10000+ levels deep with a
// fast error instead of continuing to spend quadratic time on it. This is
// NOT a kin-openapi-authored protection -- it is inherited from Go's
// stdlib json package and the vendored yaml converter -- but it does mean
// the practical exploitation window for the quadratic bug above is bounded
// (roughly depth 1 to depth ~9999), not unbounded.
func TestKinOpenAPIMaxDepthGuardBoundary(t *testing.T) {
	data := deeplyNestedItemsSpecJSON(20000)
	start := time.Now()
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromData(data)
	elapsed := time.Since(start)
	t.Logf("depth=20000 document_bytes=%d elapsed=%s err=%v", len(data), elapsed, err)
	if err == nil {
		t.Fatalf("expected a max-depth error for a 20000-level nesting chain, got none (doc=%v) -- the depth guard this test documents may have changed", doc)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("max-depth rejection took %s, expected a fast fail (<5s) -- the guard may no longer be short-circuiting before quadratic work happens", elapsed)
	}
}
