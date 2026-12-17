package jsonschemawave1

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The jsonschema-go-1 loop schemas are crash inputs for google/jsonschema-go,
// so they are NOT in this harness: they live in the private crashers path
// (crashers/upstream-wave1/google-jsonschema-go-v0.4.3/loop-schemas.json in
// the fuzz-corpus repo). WAVE1_KNOWN_FINDINGS_DIR overrides the location.
// Without that file the test that needs it skips, and says exactly why.
func knownLoopSchemas(t *testing.T) []json.RawMessage {
	t.Helper()
	dir := os.Getenv("WAVE1_KNOWN_FINDINGS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "crashers", "upstream-wave1", "google-jsonschema-go-v0.4.3")
	}
	b, err := os.ReadFile(filepath.Join(dir, "loop-schemas.json"))
	if err != nil {
		t.Skipf("jsonschema-go-1 loop schemas not present (private crashers path, %v); set WAVE1_KNOWN_FINDINGS_DIR", err)
	}
	var entries []struct {
		Name   string          `json:"name"`
		Schema json.RawMessage `json:"schema"`
	}
	if err := json.Unmarshal(b, &entries); err != nil || len(entries) == 0 {
		t.Fatalf("loop-schemas.json unreadable: %v", err)
	}
	out := make([]json.RawMessage, len(entries))
	for i, e := range entries {
		out[i] = e.Schema
	}
	return out
}

// TestLoopCheckFlagsKnownLoops: every recorded jsonschema-go-1 shape must be
// caught by the pre-check, or the skip would let the known crash through.
func TestLoopCheckFlagsKnownLoops(t *testing.T) {
	for i, s := range knownLoopSchemas(t) {
		loop, analyzable := nonConsumingRefLoop(s)
		if !loop || !analyzable {
			t.Errorf("known loop schema #%d not flagged (loop=%v analyzable=%v)", i, loop, analyzable)
		}
	}
}

// TestLoopCheckNarrow: schemas that are NOT the known finding must reach
// jsonschema-go. Recursion that consumes instance depth, plain ref chains,
// refs from inside consuming keywords back to the root, and booleans are
// not loops; anchors are reported as not analysable (and so still run).
func TestLoopCheckNarrow(t *testing.T) {
	notLoops := []string{
		`{"type":"object"}`,
		`true`,
		`{"$defs":{"n":{"type":"array","items":{"$ref":"#/$defs/n"}}},"$ref":"#/$defs/n"}`,
		`{"properties":{"child":{"$ref":"#"}}}`,
		`{"additionalProperties":{"$ref":"#"}}`,
		`{"prefixItems":[{"$ref":"#"}]}`,
		`{"anyOf":[{"type":"string"},{"items":{"$ref":"#"}}]}`,
		`{"$defs":{"a":{"$ref":"#/$defs/b"},"b":{"type":"integer"}},"allOf":[{"$ref":"#/$defs/a"}]}`,
		`{"if":{"$ref":"#/$defs/x"},"then":{"$ref":"#/$defs/x"},"$defs":{"x":{"minimum":1}}}`,
		`{"$defs":{"unused":{"$ref":"#/$defs/unused"}},"type":"string"}`, // unreachable cycle: never validated
		`{"contains":{"$ref":"#"}}`,
	}
	for _, s := range notLoops {
		if loop, analyzable := nonConsumingRefLoop([]byte(s)); loop || !analyzable {
			t.Errorf("over-broad: %s flagged loop=%v analyzable=%v", s, loop, analyzable)
		}
	}
	for _, s := range []string{
		`{"$anchor":"a","properties":{"x":{"$ref":"#a"}}}`,
		`{"$dynamicAnchor":"m","items":{"$dynamicRef":"#m"}}`,
		`{"$ref":"http://example.test/other.json"}`,
	} {
		if loop, analyzable := nonConsumingRefLoop([]byte(s)); loop || analyzable {
			t.Errorf("%s should be not-analysable and unskipped, got loop=%v analyzable=%v", s, loop, analyzable)
		}
	}
}

// TestLoopCheckDoubleSlashNarrow: only a root without $id and the exact
// reference "//" is a self-loop; near spellings stay unanalysed and run.
func TestLoopCheckDoubleSlashNarrow(t *testing.T) {
	if loop, an := nonConsumingRefLoop([]byte(`{"$ref":"//"}`)); !loop || !an {
		t.Errorf("root // self-reference not flagged: loop=%v analyzable=%v", loop, an)
	}
	if loop, an := nonConsumingRefLoop([]byte(`{"allOf":[{"$ref":"//"}]}`)); !loop || !an {
		t.Errorf("// through allOf not flagged: loop=%v analyzable=%v", loop, an)
	}
	if loop, an := nonConsumingRefLoop([]byte(`{"properties":{"c":{"$ref":"//"}}}`)); loop || !an {
		t.Errorf("// through a consuming keyword must not be a loop: loop=%v analyzable=%v", loop, an)
	}
	for _, s := range []string{
		`{"$id":"https://example.test/s","$ref":"//"}`,
		`{"$ref":"///"}`,
		`{"$ref":""}`,
		`{"$ref":"//example.test/x"}`,
	} {
		if loop, an := nonConsumingRefLoop([]byte(s)); loop || an {
			t.Errorf("%s should be not-analysable and unskipped, got loop=%v analyzable=%v", s, loop, an)
		}
	}
}
