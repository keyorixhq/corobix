package jsonschemawave1

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"regexp"

	gjs "github.com/google/jsonschema-go/jsonschema"
	"go/parser"
	"os"
	"strconv"
	"strings"
	"testing"

	sjs "github.com/santhosh-tekuri/jsonschema/v6"
)

// TestDiagDifferentialInput explains a saved FuzzJSONSchemaDifferential
// input (WAVE1_DIFF_INPUT=<corpus file>): it regenerates the case and prints
// santhosh's compile error and the generated keywords. Diagnostic only,
// skipped unless the env var is set.
func TestDiagDifferentialInput(t *testing.T) {
	p := os.Getenv("WAVE1_DIFF_INPUT")
	if p == "" {
		t.Skip("set WAVE1_DIFF_INPUT")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	e, err := parser.ParseExpr(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := strconv.Unquote(e.(*ast.CallExpr).Args[0].(*ast.BasicLit).Value)
	if err != nil {
		t.Fatal(err)
	}
	schema, instance, kws := genCase([]byte(raw))
	doc, _ := sjs.UnmarshalJSON(bytes.NewReader(schema))
	c := sjs.NewCompiler()
	_ = c.AddResource(schemaURL, doc)
	sch, cerr := c.Compile(schemaURL)
	t.Logf("keywords=%s", kws)
	t.Logf("santhosh compile error: %v", cerr)
	if cerr == nil {
		inst, _ := sjs.UnmarshalJSON(bytes.NewReader(instance))
		t.Logf("santhosh validate error: %s", redact(errStr(sch.Validate(inst))))
	}
	var gs gjs.Schema
	if err := json.Unmarshal(schema, &gs); err == nil {
		if rs, err := gs.Resolve(&gjs.ResolveOptions{ValidateDefaults: true}); err == nil {
			var gi any
			_ = json.Unmarshal(instance, &gi)
			t.Logf("google validate error (float64 decode, MCP SDK path): %s", redact(errStr(rs.Validate(gi))))
			var gn any
			dec := json.NewDecoder(bytes.NewReader(instance))
			dec.UseNumber()
			if err := dec.Decode(&gn); err == nil {
				t.Logf("google validate error (json.Number decode): %s", redact(errStr(rs.Validate(gn))))
			}
		}
	}
	// precision check: swap 2^53+1 for 2^53 (exactly representable as
	// float64); if the libraries then agree, float64 rounding was the cause
	if bytes.Contains(instance, []byte("9007199254740993")) {
		exact := bytes.ReplaceAll(instance, []byte("9007199254740993"), []byte("9007199254740992"))
		sc, sv, _ := santhoshVerdict(schema, exact)
		gc, gv, _ := googleVerdict(schema, exact, false)
		t.Logf("with 2^53 instead of 2^53+1: santhosh compiled=%v valid=%v, google resolved=%v valid=%v", sc, sv, gc, gv)
	}
	// number-representation probes present in the instance (names only)
	for _, probe := range []string{"1.0", "4.0", "-0", "1e2", "9007199254740993", "2.5"} {
		if bytes.Contains(instance, []byte(probe)) {
			t.Logf("instance contains number probe %s", probe)
		}
	}
}

func errStr(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

var (
	reQuoted = regexp.MustCompile(`"[^"]*"`)
	reNum    = regexp.MustCompile(`\b-?[0-9][0-9.eE+-]*\b`)
)

// redact keeps keyword names and schema/instance locations but replaces
// quoted strings and numbers, so no generated value is printed.
func redact(s string) string {
	s = reQuoted.ReplaceAllStringFunc(s, func(q string) string {
		switch strings.Trim(q, `"`) {
		case "null", "boolean", "integer", "number", "string", "array", "object":
			return q // JSON type names are not instance data
		}
		return `"…"`
	})
	return reNum.ReplaceAllString(s, "#")
}
