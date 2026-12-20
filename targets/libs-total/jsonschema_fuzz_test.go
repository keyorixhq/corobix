// santhosh-tekuri/jsonschema v6 — total fuzzing of UnmarshalJSON, Compile, Validate
// and the built-in formats. Oracles are plain functions over injectable subjects so the
// self-tests at the bottom can plant a defect and require a report.
package libstotal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

var jsDrafts = []*jsonschema.Draft{jsonschema.Draft4, jsonschema.Draft6, jsonschema.Draft7, jsonschema.Draft2019, jsonschema.Draft2020}

// jsBuiltinFormats are the 18 formats the pinned version ships.
var jsBuiltinFormats = []string{
	"json-pointer", "relative-json-pointer", "uuid", "duration", "period", "ipv4", "ipv6",
	"hostname", "email", "date", "time", "date-time", "uri", "iri", "uri-reference",
	"iri-reference", "uri-template", "semver",
}

// noLoader keeps a fuzzed schema from reaching the file system or the network.
type noLoader struct{}

func (noLoader) Load(url string) (any, error) { return nil, errors.New("loading disabled") }

func jsNewCompiler(ctrl byte) *jsonschema.Compiler {
	c := jsonschema.NewCompiler()
	c.UseLoader(noLoader{})
	c.DefaultDraft(jsDrafts[int(ctrl)%len(jsDrafts)])
	if ctrl&0x08 != 0 {
		c.AssertFormat()
	}
	if ctrl&0x10 != 0 {
		c.AssertContent()
	}
	return c
}

func jsCompile(ctrl byte, doc any) (*jsonschema.Schema, error) {
	c := jsNewCompiler(ctrl)
	if err := c.AddResource("mem://s.json", doc); err != nil {
		return nil, err
	}
	return c.Compile("mem://s.json")
}

func jsParse(b []byte) (any, error) { return jsonschema.UnmarshalJSON(bytes.NewReader(b)) }

// splitCtrl returns the control byte and the rest.
func splitCtrl(data []byte) (byte, []byte) {
	if len(data) == 0 {
		return 0, nil
	}
	return data[0], data[1:]
}

func jsSeeds() [][]byte {
	s := []string{
		`{}`, `true`, `{"type":"object","properties":{"a":{"type":"integer","minimum":1}},"required":["a"]}`,
		`{"$id":"mem://r","type":"array","items":{"$ref":"mem://r"}}`,
		`{"$defs":{"x":{"type":"string","pattern":"^a+$"}},"$ref":"#/$defs/x"}`,
		`{"oneOf":[{"type":"string"},{"type":"number","multipleOf":0.5}],"not":{"const":3}}`,
		`{"if":{"properties":{"k":{"const":1}}},"then":{"required":["v"]},"else":{"minProperties":2}}`,
		`{"type":"string","format":"date-time","contentEncoding":"base64","contentMediaType":"application/json"}`,
		`{"$schema":"http://json-schema.org/draft-04/schema#","type":"number","exclusiveMinimum":true,"minimum":1}`,
		`{"dependentRequired":{"a":["b"]},"unevaluatedProperties":false,"patternProperties":{"^x":{"type":"null"}}}`,
		`[1,2,{"a":[null,true,1.5e300,"s"]}]`, `1e999999`, `{"a":1,"a":2}`, `"\ud800"`, `-0`, `123456789012345678901234567890`,
	}
	out := make([][]byte, 0, len(s)*2)
	for i, x := range s {
		out = append(out, append([]byte{byte(i)}, x...))
	}
	return out
}

func jsGuarded(f *testing.F, dl func(*testing.T, func()), name string, extra [][]byte, body func(data []byte) string) {
	s := &seedSet{f: f}
	for _, b := range append(jsSeeds(), extra...) {
		s.add(b)
	}
	g := newGuard(f, name, s.all, func(b []byte) { _ = body(b) })
	f.Fuzz(func(t *testing.T, data []byte) {
		var verdict string
		c := g.measure(len(data), func() { dl(t, func() { verdict = body(data) }) })
		g.check(t, c)
		if verdict != "" {
			t.Fatalf("%s: %s", name, verdict)
		}
	})
}

// ---- oracles -------------------------------------------------------------------

// oracleParseRoundTrip: a parsed document marshals with encoding/json and parses back
// to an equal document (idempotence of parse∘marshal). Does NOT verify that the parser
// accepts exactly the RFC 8259 language.
func oracleParseRoundTrip(data []byte, parse func([]byte) (any, error), marshal func(any) ([]byte, error)) string {
	v1, err := parse(data)
	if err != nil {
		return ""
	}
	b, err := marshal(v1)
	if err != nil {
		return fmt.Sprintf("parsed value does not marshal: %v", err)
	}
	v2, err := parse(b)
	if err != nil {
		return fmt.Sprintf("marshalled value does not parse: %v", err)
	}
	if canon(v1) != canon(v2) {
		return "parse(marshal(parse(b))) differs from parse(b)"
	}
	return ""
}

// oracleDeterministic: running fn twice gives the same verdict, and the input
// document is unchanged by it. Does NOT verify the verdict itself is correct.
func oracleDeterministic(doc any, run func() string) string {
	before := canon(doc)
	a, b := run(), run()
	if a != b {
		return fmt.Sprintf("non-deterministic verdict: %q vs %q", a, b)
	}
	if canon(doc) != before {
		return "the call mutated its input document"
	}
	return ""
}

// oracleOutputs: every output form of a validation error marshals as JSON.
// Does NOT verify the structure of the output units.
func oracleOutputs(err error) string {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return ""
	}
	for name, v := range map[string]any{"flag": ve.FlagOutput(), "basic": ve.BasicOutput(), "detailed": ve.DetailedOutput()} {
		if _, merr := json.Marshal(v); merr != nil {
			return fmt.Sprintf("%s output does not marshal: %v", name, merr)
		}
	}
	_ = ve.Error()
	return ""
}

// verdictClass is accept/reject only. Error TEXT is deliberately not compared: message
// ordering is outside the determinism oracle (listed under "not verified" in the README).
func verdictClass(err error) string {
	if err == nil {
		return "accept"
	}
	return "reject"
}

// ---- targets -------------------------------------------------------------------

// FuzzJSONSchemaUnmarshalJSON — the document parser.
func FuzzJSONSchemaUnmarshalJSON(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	jsGuarded(f, dl, "jsonschema-unmarshal", nil, func(data []byte) string {
		_, rest := splitCtrl(data)
		return oracleParseRoundTrip(rest, jsParse, json.Marshal)
	})
}

// FuzzJSONSchemaCompile — schema compilation under every draft and option byte.
// Oracle: determinism of the compile verdict. Does NOT verify the compiled schema
// accepts or rejects instances correctly.
func FuzzJSONSchemaCompile(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	jsGuarded(f, dl, "jsonschema-compile", nil, func(data []byte) string {
		ctrl, rest := splitCtrl(data)
		doc, err := jsParse(rest)
		if err != nil {
			return ""
		}
		return oracleDeterministic(doc, func() string { _, err := jsCompile(ctrl, doc); return verdictClass(err) })
	})
}

// FuzzJSONSchemaValidate — compile the schema, validate an instance. Input layout:
// control byte, schema JSON, 0x00, instance JSON. Oracles: determinism, no mutation of
// schema or instance, output builders marshal. Does NOT verify validation outcomes
// against a reference implementation.
func FuzzJSONSchemaValidate(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	var extra [][]byte
	for _, s := range []string{
		"\x00{\"type\":\"integer\"}\x005", "\x18{\"type\":\"string\",\"format\":\"email\"}\x00\"a@b\"",
		"\x00{\"properties\":{\"a\":{\"minimum\":2}}}\x00{\"a\":1}", "\x00{\"uniqueItems\":true}\x00[1,1.0,[1],[1]]",
		"\x01{\"$id\":\"mem://r\",\"type\":\"array\",\"items\":{\"$ref\":\"mem://r\"}}\x00[[[[[]]]]]",
	} {
		extra = append(extra, []byte(s))
	}
	jsGuarded(f, dl, "jsonschema-validate", extra, func(data []byte) string {
		ctrl, rest := splitCtrl(data)
		schemaB, instB, _ := bytes.Cut(rest, []byte{0})
		sdoc, err := jsParse(schemaB)
		if err != nil {
			return ""
		}
		idoc, err := jsParse(instB)
		if err != nil {
			return ""
		}
		sch, err := jsCompile(ctrl, sdoc)
		if err != nil {
			return ""
		}
		var last error
		if msg := oracleDeterministic(idoc, func() string { last = sch.Validate(idoc); return verdictClass(last) }); msg != "" {
			return msg
		}
		return oracleOutputs(last)
	})
}

// FuzzJSONSchemaFormats — every built-in format against an arbitrary string, with
// format assertion on. Oracle: determinism and output builders. Does NOT verify the
// per-format grammar against its RFC.
func FuzzJSONSchemaFormats(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	var extra [][]byte
	for i, v := range []string{"a@b.co", "2020-02-30", "12:00:00Z", "::1", "P1Y2M", "/a/~0", "1.2.3-rc.1", "http://[::1]/x", "ex ample", "{a}/{+b}", "3f2504e0-4f89-11d3-9a0c-0305e82c3301"} {
		extra = append(extra, append([]byte{byte(i)}, v...))
	}
	cache := map[string]*jsonschema.Schema{}
	for _, name := range jsBuiltinFormats {
		c := jsNewCompiler(0x08)
		sdoc, _ := jsParse([]byte(fmt.Sprintf(`{"format":%q}`, name)))
		if err := c.AddResource("mem://f.json", sdoc); err != nil {
			f.Fatal(err)
		}
		sch, err := c.Compile("mem://f.json")
		if err != nil {
			f.Fatal(err)
		}
		cache[name] = sch
	}
	jsGuarded(f, dl, "jsonschema-formats", extra, func(data []byte) string {
		ctrl, rest := splitCtrl(data)
		sch := cache[jsBuiltinFormats[int(ctrl)%len(jsBuiltinFormats)]]
		val := string(rest)
		var last error
		if msg := oracleDeterministic(val, func() string { last = sch.Validate(val); return verdictClass(last) }); msg != "" {
			return msg
		}
		return oracleOutputs(last)
	})
}

// ---- bounded deep recursion ----------------------------------------------------

const jsRecursiveSchema = `{"$id":"mem://r","type":"array","items":{"$ref":"mem://r"}}`

func jsNested(depth int) any {
	var v any = []any{}
	for i := 0; i < depth; i++ {
		v = []any{v}
	}
	return v
}

// TestJSONSchemaValidateDeepRecursionBounded validates hand-built nested arrays
// against a self-referencing schema at depths far below the runtime stack limit, and
// requires allocation to stay linear in depth. Does NOT probe the stack limit itself:
// that depth is deliberately not attempted here.
func TestJSONSchemaValidateDeepRecursionBounded(t *testing.T) {
	sdoc, err := jsParse([]byte(jsRecursiveSchema))
	if err != nil {
		t.Fatal(err)
	}
	sch, err := jsCompile(0x04, sdoc)
	if err != nil {
		t.Fatal(err)
	}
	run := func(depth int) { _ = sch.Validate(jsNested(depth)) }
	var seeds [][]byte
	for _, d := range []int{256, 512, 1024} {
		seeds = append(seeds, make([]byte, d)) // seed "size" = depth
	}
	g := newGuard(t, "jsonschema-deep-recursion", seeds, func(b []byte) { run(len(b)) })
	for _, d := range []int{2048, 4096} {
		c := g.measure(d, func() { withinDeadline(t, func() { run(d) }) })
		g.check(t, c)
	}
}

// ---- oracle self-tests (red proof) ---------------------------------------------

func TestJSONSchemaOraclesCatchPlantedDefects(t *testing.T) {
	t.Run("parse-roundtrip", func(t *testing.T) {
		lossy := func(any) ([]byte, error) { return []byte(`[]`), nil }
		if oracleParseRoundTrip([]byte(`{"a":[1]}`), jsParse, lossy) == "" {
			t.Fatal("a marshaller that drops content was not reported")
		}
		if msg := oracleParseRoundTrip([]byte(`{"a":[1,"x",null,1.5]}`), jsParse, json.Marshal); msg != "" {
			t.Fatalf("real codec reported: %s", msg)
		}
	})
	t.Run("deterministic", func(t *testing.T) {
		n := 0
		if oracleDeterministic(1, func() string { n++; return fmt.Sprint(n) }) == "" {
			t.Fatal("a flapping verdict was not reported")
		}
		doc := map[string]any{"a": 1}
		if oracleDeterministic(doc, func() string { doc["b"] = 2; return "x" }) == "" {
			t.Fatal("a mutated input was not reported")
		}
		if msg := oracleDeterministic(doc, func() string { return "x" }); msg != "" {
			t.Fatalf("stable run reported: %s", msg)
		}
	})
	t.Run("outputs", func(t *testing.T) {
		sdoc, _ := jsParse([]byte(`{"type":"integer"}`))
		sch, err := jsCompile(0, sdoc)
		if err != nil {
			t.Fatal(err)
		}
		if msg := oracleOutputs(sch.Validate("x")); msg != "" {
			t.Fatalf("real error reported: %s", msg)
		}
		// A non-validation error is outside the oracle and must be ignored, not reported.
		if msg := oracleOutputs(errors.New("plain")); msg != "" {
			t.Fatalf("plain error reported: %s", msg)
		}
	})
	t.Run("formats-listed", func(t *testing.T) {
		if len(jsBuiltinFormats) != 18 || strings.Contains(strings.Join(jsBuiltinFormats, ","), ",,") {
			t.Fatal("format list drifted from the 18 built-ins")
		}
	})
	t.Run("recursion-guard", func(t *testing.T) {
		var seeds [][]byte
		for _, d := range []int{256, 512, 1024} {
			seeds = append(seeds, make([]byte, d))
		}
		g := newGuard(t, "planted", seeds, func(b []byte) { sinkAlloc(64 * len(b)) })
		c := g.measure(4096, func() { sinkAlloc(4096 * 4096) })
		fired := false
		g.budget.Check(func(string, ...any) { fired = true }, c)
		if !fired {
			t.Fatal("quadratic allocation in depth was not reported")
		}
	})
}
