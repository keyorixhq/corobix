package crossimpl

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Pair c: santhosh-tekuri/jsonschema/v6 (draft 2020-12) vs python jsonschema
// (Draft202012Validator). Format assertion is off on both sides (default).

type jsRes struct {
	schemaOK bool
	valid    bool
}

const jsDialect = `"$schema":"https://json-schema.org/draft/2020-12/schema"`

func goJSON(schema, instance string) (jsRes, error) {
	c := jsonschema.NewCompiler()
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(schema))
	if err != nil {
		return jsRes{}, fmt.Errorf("generator produced bad schema JSON: %v", err)
	}
	if err := c.AddResource("mem:///s.json", doc); err != nil {
		return jsRes{}, nil
	}
	sch, err := c.Compile("mem:///s.json")
	if err != nil {
		return jsRes{}, nil
	}
	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(instance))
	if err != nil {
		return jsRes{}, fmt.Errorf("generator produced bad instance JSON: %v", err)
	}
	return jsRes{schemaOK: true, valid: sch.Validate(inst) == nil}, nil
}

func pyJSON(schema, instance string) (jsRes, error) {
	a, err := askPython([]byte(schema), []byte(instance))
	if err != nil {
		return jsRes{}, err
	}
	if a.Timeout {
		return jsRes{}, fmt.Errorf("%w: python timeout", ErrNoOracle)
	}
	if a.SchemaInvalid {
		return jsRes{}, nil
	}
	if a.Err != "" {
		return jsRes{}, fmt.Errorf("%w: python error %s", ErrNoOracle, a.Err)
	}
	return jsRes{schemaOK: true, valid: a.Valid}, nil
}

func jsClass(g, p jsRes) string {
	switch {
	case !g.schemaOK && !p.schemaOK:
		return ""
	case g.schemaOK && !p.schemaOK:
		return "schema:go-accepts-python-rejects"
	case !g.schemaOK && p.schemaOK:
		return "schema:go-rejects-python-accepts"
	case g.valid && !p.valid:
		return "valid:go-true-python-false"
	case !g.valid && p.valid:
		return "valid:go-false-python-true"
	}
	return ""
}

// ---- generator -------------------------------------------------------------

var (
	jsScalars = []string{`0`, `1`, `-1`, `2`, `3`, `10`, `1.5`, `0.5`, `1.0`, `2.0`, `9007199254740993`, `-0`, `1e2`,
		`"a"`, `""`, `"ab"`, `"abc"`, `"é"`, `"😀"`, `"a\nb"`, `"x1"`, `"A"`, `true`, `false`, `null`}
	jsTypes = []string{"null", "boolean", "object", "array", "number", "string", "integer"}
	jsKeys  = []string{"a", "b", "c", "ab"}
	jsPats  = []string{`^a`, `a$`, `^[a-c]+$`, `\\d`, `^\\w+$`, `x.`, `^.{2}$`, `(?i)a`, `a|b`}
)

func jsValue(r *rd, depth int) string {
	if depth <= 0 || r.yes(5, 8) {
		return r.pick(jsScalars...)
	}
	if r.yes(1, 2) {
		var parts []string
		for i := r.n(3); i > 0; i-- {
			parts = append(parts, jsValue(r, depth-1))
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	var parts []string
	seen := map[string]bool{}
	for i := r.n(3); i > 0; i-- {
		k := r.pick(jsKeys...)
		if !seen[k] {
			seen[k] = true
			parts = append(parts, fmt.Sprintf("%q:%s", k, jsValue(r, depth-1)))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

var jsKindKw = map[string][]string{
	"number": {"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"},
	"string": {"minLength", "maxLength", "pattern"},
	"array": {"items", "prefixItems", "minItems", "maxItems", "uniqueItems", "contains", "minContains",
		"maxContains", "unevaluatedItems"},
	"object": {"properties", "required", "additionalProperties", "propertyNames", "minProperties",
		"maxProperties", "dependentRequired", "unevaluatedProperties"},
}

func jsKind(inst string) string {
	switch {
	case strings.HasPrefix(inst, "["):
		return "array"
	case strings.HasPrefix(inst, "{"):
		return "object"
	case strings.HasPrefix(inst, `"`):
		return "string"
	case inst == "true" || inst == "false" || inst == "null":
		return ""
	}
	return "number"
}

func jsSchema(r *rd, depth int, noPattern bool, inst string) string {
	if r.yes(1, 12) {
		return r.pick("true", "false", "{}")
	}
	var kv []string
	add := func(k, v string) { kv = append(kv, fmt.Sprintf("%q:%s", k, v)) }
	has := map[string]bool{}
	for i := 1 + r.n(3); i > 0 && !r.done(); i-- {
		kind := jsKind(inst)
		var k string
		if kws := jsKindKw[kind]; kws != nil && r.yes(2, 3) {
			k = r.pick(kws...)
		} else {
			k = r.pick("type", "enum", "const", "allOf", "anyOf", "oneOf", "not", "if", "then", "else")
		}
		_ = r.pick("type", "enum", "const", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
			"multipleOf", "minLength", "maxLength", "pattern", "items", "prefixItems", "minItems", "maxItems",
			"uniqueItems", "contains", "minContains", "maxContains", "properties", "required",
			"additionalProperties", "propertyNames", "minProperties", "maxProperties", "dependentRequired",
			"allOf", "anyOf", "oneOf", "not", "if", "then", "else", "unevaluatedProperties", "unevaluatedItems")
		if has[k] {
			continue
		}
		has[k] = true
		sub := func() string {
			if depth <= 0 {
				return r.pick("true", "false", "{}", `{"type":"string"}`, `{"type":"integer"}`)
			}
			return jsSchema(r, depth-1, noPattern, inst)
		}
		list := func() string {
			var ps []string
			for j := 1 + r.n(2); j > 0; j-- {
				ps = append(ps, sub())
			}
			return "[" + strings.Join(ps, ",") + "]"
		}
		num := func() string { return r.pick(`0`, `1`, `2`, `3`, `10`, `0.5`, `1.5`, `-1`, `1.0`, `3.0`) }
		cnt := func() string { return r.pick(`0`, `1`, `2`, `3`, `1.0`) }
		switch k {
		case "type":
			if r.yes(1, 3) {
				add(k, fmt.Sprintf("[%q,%q]", r.pick(jsTypes...), r.pick(jsTypes...)))
			} else {
				add(k, fmt.Sprintf("%q", r.pick(jsTypes...)))
			}
		case "enum":
			if r.yes(1, 2) {
				add(k, "["+inst+","+jsValue(r, 1)+"]")
			} else {
				add(k, "["+jsValue(r, 1)+","+jsValue(r, 1)+"]")
			}
		case "const":
			if r.yes(1, 2) {
				add(k, inst)
			} else {
				add(k, jsValue(r, 2))
			}
		case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum":
			add(k, num())
		case "multipleOf":
			add(k, r.pick(`1`, `2`, `3`, `0.5`, `0.25`)) // binary-exact: see J1 in known_test.go
		case "minLength", "maxLength", "minItems", "maxItems", "minContains", "maxContains", "minProperties", "maxProperties":
			add(k, cnt())
		case "pattern":
			if noPattern {
				continue
			}
			add(k, `"`+r.pick(jsPats...)+`"`)
		case "uniqueItems":
			add(k, r.pick("true", "false"))
		case "items", "contains", "propertyNames", "not", "if", "then", "else", "unevaluatedItems", "unevaluatedProperties":
			add(k, sub())
		case "additionalProperties":
			add(k, sub())
		case "prefixItems", "allOf", "anyOf", "oneOf":
			add(k, list())
		case "properties":
			var ps []string
			seen := map[string]bool{}
			for j := 1 + r.n(2); j > 0; j-- {
				pk := r.pick(jsKeys...)
				if !seen[pk] {
					seen[pk] = true
					ps = append(ps, fmt.Sprintf("%q:%s", pk, sub()))
				}
			}
			add(k, "{"+strings.Join(ps, ",")+"}")
		case "required":
			add(k, fmt.Sprintf("[%q]", r.pick(jsKeys...)))
		case "dependentRequired":
			add(k, fmt.Sprintf(`{%q:[%q]}`, r.pick(jsKeys...), r.pick(jsKeys...)))
		}
	}
	return "{" + strings.Join(kv, ",") + "}"
}

func genJS(data []byte, noPattern bool) (schema, instance string) {
	r := &rd{b: data}
	inst := jsValue(r, 3)
	s := jsSchema(r, 2, noPattern, inst)
	if s == "true" || s == "false" {
		// keep the dialect declaration reachable: wrap
		s = fmt.Sprintf(`{"allOf":[%s]}`, s)
	}
	s = "{" + jsDialect + "," + strings.TrimPrefix(s, "{")
	if strings.HasSuffix(s, ",}") {
		s = strings.TrimSuffix(s, ",}") + "}"
	}
	return s, inst
}

func jsBoth(t testing.TB, schema, instance string) (string, bool) {
	g, err := goJSON(schema, instance)
	if err != nil {
		if errors.Is(err, ErrNoOracle) {
			oracleOrSkip(t, err)
			return "", false
		}
		return "", false // generator produced something we cannot parse: not a finding
	}
	p, err := pyJSON(schema, instance)
	if !oracleOrSkip(t, err) {
		return "", false
	}
	return jsClass(g, p), true
}

var jsSeeds = [][2]string{
	{`{` + jsDialect + `,"type":"integer"}`, `1.0`},
	{`{` + jsDialect + `,"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}`, `{"a":"x"}`},
	{`{` + jsDialect + `,"multipleOf":0.5}`, `1.5`},
	{`{` + jsDialect + `,"uniqueItems":true}`, `[1,1.0]`},
	{`{` + jsDialect + `,"maxLength":1}`, `"😀"`},
	{`{` + jsDialect + `,"enum":[1,{"a":[1]}]}`, `{"a":[1.0]}`},
}

func FuzzCrossJSONSchema(f *testing.F) {
	for i := 0; i < 24; i++ {
		f.Add(detData(i, 48))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		schema, inst := genJS(data, false)
		cls, ok := jsBoth(t, schema, inst)
		if !ok {
			return
		}
		if cls != "" && !jsWaived(cls, schema, inst) {
			t.Fatalf("JSON Schema oracle %s schemalen=%d instlen=%d", cls, len(schema), len(inst))
		}
	})
}

// ---- calibration -----------------------------------------------------------

func TestJSONSchemaControlSeedsAgree(t *testing.T) {
	for i, s := range jsSeeds {
		cls, ok := jsBoth(t, s[0], s[1])
		if !ok {
			return
		}
		if cls != "" && !jsWaived(cls, s[0], s[1]) {
			t.Errorf("seed %d: control disagrees: %s", i, cls)
		}
	}
}

func TestJSONSchemaPlantedDefectsFlagged(t *testing.T) {
	s := jsSeeds[1]
	g, _ := goJSON(s[0], s[1])
	p, err := pyJSON(s[0], s[1])
	if !oracleOrSkip(t, err) {
		return
	}
	if !(g.schemaOK && g.valid && p.valid) {
		t.Fatal("control seed not valid on both sides")
	}
	flip := g
	flip.valid = false
	if jsClass(flip, p) == "" {
		t.Error("planted wrong verdict not flagged")
	}
	bad := g
	bad.schemaOK = false
	if jsClass(bad, p) == "" {
		t.Error("planted schema rejection not flagged")
	}
}

func TestAgreementRateJSONSchema(t *testing.T) {
	n := 1500
	if v := os.Getenv("CROSSIMPL_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	hist := map[string]int{}
	for i := 0; i < n; i++ {
		schema, inst := genJS(detData(i, 48), false)
		cls, ok := jsBoth(t, schema, inst)
		if !ok {
			continue
		}
		if cls == "" {
			g, _ := goJSON(schema, inst)
			switch {
			case !g.schemaOK:
				cls = "agree:schema-rejected"
			case g.valid:
				cls = "agree:valid"
			default:
				cls = "agree:invalid"
			}
			if os.Getenv("CROSSIMPL_SHOW") == "2" && i < 12 {
				t.Logf("%s\n schema=%s\n inst=%s", cls, schema, inst)
			}
		} else if jsWaived(cls, schema, inst) {
			cls = "waived:" + cls
		} else if os.Getenv("CROSSIMPL_SHOW") == "1" && hist[cls] < 4 {
			t.Logf("SAMPLE %s\n schema=%s\n inst=%s", cls, schema, inst)
		}
		hist[cls]++
	}
	t.Logf("jsonschema agreement over %d generated (schema, instance) pairs: %v", n, hist)
}
