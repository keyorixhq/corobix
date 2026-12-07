package jsonschemawave1

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The jsonschema-go-1 loop schemas are crash inputs for google/jsonschema-go,
// so they are NOT in this harness: they live in the private crashers path
// (crashers/upstream-wave1/google-jsonschema-go-v0.4.3/loop-schemas.json in
// the fuzz-corpus repo). WAVE1_KNOWN_FINDINGS_DIR overrides the location.
// Without that file the two tests that need it skip, and say exactly why.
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

// knownLoopSchemaNamed returns one recorded loop schema by its name.
func knownLoopSchemaNamed(t *testing.T, name string) json.RawMessage {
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
	if err := json.Unmarshal(b, &entries); err != nil {
		t.Fatalf("loop-schemas.json unreadable: %v", err)
	}
	for _, e := range entries {
		if e.Name == name {
			return e.Schema
		}
	}
	t.Skipf("loop schema %q not recorded in loop-schemas.json", name)
	return nil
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

// TestKnownFindingJSONSchemaGo1Canary runs one recorded loop schema against
// the PINNED google/jsonschema-go in a child process and requires the known
// crash. Green = the skip still hides a real, current finding. Red = the
// pinned version no longer crashes: if a fixed version was pinned, delete
// the skip (loopcheck_test.go, googleAllowed) and this canary.
func TestKnownFindingJSONSchemaGo1Canary(t *testing.T) {
	schemas := knownLoopSchemas(t)
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "WAVE1_CANARY_SCHEMA="+string(schemas[0]))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "fatal error: stack overflow") {
		t.Fatalf("jsonschema-go-1 no longer reproduces on the pinned google/jsonschema-go (child exitErr=%v). "+
			"If a fixed version is pinned, delete the jsonschema-go-1 skip and this canary.", err)
	}
}

// TestKnownFindingJSONSchemaGo1DoubleSlashCanary: the same finding through
// the "//" spelling of a root self-reference. Red when it stops crashing.
func TestKnownFindingJSONSchemaGo1DoubleSlashCanary(t *testing.T) {
	schema := knownLoopSchemaNamed(t, "self-ref-double-slash")
	if loop, analyzable := nonConsumingRefLoop(schema); !loop || !analyzable {
		t.Fatalf("the // spelling is not caught by the pre-check (loop=%v analyzable=%v)", loop, analyzable)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "WAVE1_CANARY_SCHEMA="+string(schema))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "fatal error: stack overflow") {
		t.Fatalf("jsonschema-go-1 (// spelling) no longer reproduces on the pinned google/jsonschema-go (child exitErr=%v). "+
			"If a fixed version is pinned, delete the jsonschema-go-1 skip and these canaries.", err)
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

// TestMain's child mode for the canary: validate the schema and exit 0
// (reached only if validation terminates, i.e. the finding is fixed).
func TestMain(m *testing.M) {
	if s := os.Getenv("WAVE1_CANARY_SCHEMA"); s != "" {
		googleVerdict([]byte(s), []byte(`{"k":1}`), false)
		os.Exit(0)
	}
	os.Exit(m.Run())
}
