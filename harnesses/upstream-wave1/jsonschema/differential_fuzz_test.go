package jsonschemawave1

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The differential target generates a schema from a keyword subset that both
// implementations support with the same Draft 2020-12 meaning, and an
// instance written as JSON TEXT (so number spellings like 1.0, -0 and 1e2
// survive: "is 1.0 an integer" and "are 1 and 1.0 equal for uniqueItems" are
// deliberate probes). Excluded on purpose, because the two libraries are
// allowed to differ: format (assertion vs annotation), content*,
// unevaluated*, $dynamicRef, remote $ref, and non-integer multipleOf (float
// rounding policy).
//
// A disagreement is a logic/differential mismatch to adjudicate against the
// spec; it does not by itself say which library is wrong.

type dgen struct {
	data []byte
	pos  int
	kw   map[string]bool // keywords used, for the failure message
}

func (g *dgen) next() byte {
	if g.pos >= len(g.data) {
		return 0
	}
	b := g.data[g.pos]
	g.pos++
	return b
}

func (g *dgen) pick(n int) int { return int(g.next()) % n }

var (
	dTypes    = []string{"null", "boolean", "integer", "number", "string", "array", "object"}
	dPatterns = []string{"^a", "b$", "^[0-9]+$", "^.{2}$", "x|y", "^$", "é"}
	dProps    = []string{"a", "b", "c", "x1"}
)

func (g *dgen) small() int { return g.pick(5) }

func (g *dgen) schema(depth int) any {
	if depth > 2 || g.pick(8) == 0 {
		if g.pick(4) == 0 {
			g.kw["boolean-schema"] = true
			return g.pick(2) == 0
		}
		return map[string]any{}
	}
	s := map[string]any{}
	for i, n := 0, 1+g.pick(3); i < n; i++ {
		switch g.pick(22) {
		case 0:
			s["type"] = dTypes[g.pick(len(dTypes))]
		case 1:
			// two DISTINCT types: the metaschema requires uniqueItems, and
			// santhosh meta-validates schemas while google does not (a
			// design difference, not a defect; a duplicate here was the
			// first harness artifact this target found)
			i := g.pick(len(dTypes))
			j := (i + 1 + g.pick(len(dTypes)-1)) % len(dTypes)
			s["type"] = []string{dTypes[i], dTypes[j]}
		case 2:
			s["enum"] = []any{g.small(), "a", nil, g.pick(2) == 0}
		case 3:
			s["const"] = g.small()
		case 4:
			s["minimum"] = g.small() - 2
		case 5:
			s["maximum"] = g.small()
		case 6:
			s["exclusiveMinimum"] = g.small() - 2
		case 7:
			s["multipleOf"] = 1 + g.pick(4)
		case 8:
			s["minLength"], s["maxLength"] = g.small(), 1+g.small()
		case 9:
			s["pattern"] = dPatterns[g.pick(len(dPatterns))]
		case 10:
			s["minItems"], s["maxItems"] = g.small(), 1+g.small()
		case 11:
			s["uniqueItems"] = true
		case 12:
			s["items"] = g.schema(depth + 1)
		case 13:
			s["prefixItems"] = []any{g.schema(depth + 1), g.schema(depth + 1)}
		case 14:
			s["contains"] = g.schema(depth + 1)
			s["minContains"] = g.pick(3)
		case 15:
			props := map[string]any{}
			for j, m := 0, 1+g.pick(3); j < m; j++ {
				props[dProps[g.pick(len(dProps))]] = g.schema(depth + 1)
			}
			s["properties"] = props
			s["required"] = []string{dProps[g.pick(len(dProps))]}
		case 16:
			if g.pick(2) == 0 {
				s["additionalProperties"] = g.pick(2) == 0
			} else {
				s["additionalProperties"] = g.schema(depth + 1)
			}
		case 17:
			s["patternProperties"] = map[string]any{"^x": g.schema(depth + 1)}
		case 18:
			s["propertyNames"] = map[string]any{"maxLength": 1 + g.small()}
			s["minProperties"] = g.pick(3)
		case 19:
			kw := []string{"allOf", "anyOf", "oneOf"}[g.pick(3)]
			s[kw] = []any{g.schema(depth + 1), g.schema(depth + 1)}
		case 20:
			s["not"] = g.schema(depth + 1)
		case 21:
			s["if"], s["then"], s["else"] = g.schema(depth+1), g.schema(depth+1), g.schema(depth+1)
		}
	}
	if depth > 0 && g.pick(6) == 0 {
		s["$ref"] = "#/$defs/d0"
	}
	for k := range s {
		g.kw[k] = true
	}
	return s
}

var dStrings = []string{`""`, `"a"`, `"ab"`, `"b"`, `"12"`, `"x"`, `"é"`, `"😀"`, `"\u0000"`, `"aé"`}
// dNumbers deliberately has no integer above 2^53: such a value is rounded
// when decoded into float64 (how google/jsonschema-go's callers, the MCP SDK
// included, hand it instances), while santhosh decodes exactly. That
// representation difference was the second disagreement this target found,
// confirmed by swapping 2^53+1 for 2^53 (verdicts then agree); it is logged
// as an observation, not a defect, and excluded here.
var dNumbers = []string{"0", "-0", "1", "1.0", "2", "2.5", "-1", "1e2", "3", "4.0"}

func (g *dgen) instance(depth int, b *strings.Builder) {
	k := g.pick(7)
	if depth > 2 && k >= 5 {
		k = 2
	}
	switch k {
	case 0:
		b.WriteString("null")
	case 1:
		b.WriteString([]string{"true", "false"}[g.pick(2)])
	case 2, 3:
		b.WriteString(dNumbers[g.pick(len(dNumbers))])
	case 4:
		b.WriteString(dStrings[g.pick(len(dStrings))])
	case 5:
		b.WriteString("[")
		for i, n := 0, g.pick(4); i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			g.instance(depth+1, b)
		}
		b.WriteString("]")
	case 6:
		b.WriteString("{")
		seen := map[string]bool{}
		first := true
		for i, n := 0, g.pick(4); i < n; i++ {
			key := dProps[g.pick(len(dProps))]
			if seen[key] {
				continue // duplicate keys: decoders legitimately differ
			}
			seen[key] = true
			if !first {
				b.WriteString(",")
			}
			first = false
			b.WriteString(strconv.Quote(key) + ":")
			g.instance(depth+1, b)
		}
		b.WriteString("}")
	}
}

// genCase returns schema and instance JSON plus the keywords the schema used.
func genCase(data []byte) (schema, instance []byte, keywords string) {
	g := &dgen{data: data, kw: map[string]bool{}}
	root, _ := g.schema(0).(map[string]any)
	if root == nil {
		root = map[string]any{}
	}
	root["$schema"] = draft2020
	root["$defs"] = map[string]any{"d0": g.schema(1)}
	schema, _ = json.Marshal(root)
	var ib strings.Builder
	g.instance(0, &ib)
	var kws []string
	for k := range g.kw {
		kws = append(kws, k)
	}
	sort.Strings(kws)
	return schema, []byte(ib.String()), strings.Join(kws, ",")
}

func FuzzJSONSchemaDifferential(f *testing.F) {
	f.Add([]byte{0, 15, 3, 0, 2, 6, 1, 2})
	f.Add([]byte{1, 11, 0, 5, 3, 2, 1, 2, 3, 0})
	f.Add([]byte{2, 9, 4, 4, 2, 4})
	f.Add([]byte{0, 19, 1, 3, 0, 0, 5, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 512 {
			return
		}
		schema, instance, kws := genCase(data)
		if !waiversOff() && !googleAllowed(schema) { // known difference: non-consuming $ref loop, google errors and santhosh accepts, see loopcheck_test.go
			return
		}
		var sc, sv, sok, gc, gv, gok bool
		guarded(t, "jsonschema differential", len(schema)+len(instance), func() {
			sc, sv, sok = santhoshVerdict(schema, instance)
			gc, gv, gok = googleVerdict(schema, instance, false)
		})
		if !sc || !gc || !sok || !gok {
			// generated schemas use only shared keywords; one side rejecting
			// the schema or instance outright is itself a disagreement
			if sc != gc || sok != gok {
				t.Fatalf("DIFF(schema-accept): santhosh compiled=%v instanceOK=%v, google resolved=%v instanceOK=%v; keywords=%s", sc, sok, gc, gok, kws)
			}
			return
		}
		if sv != gv {
			t.Fatalf("DIFF(verdict): santhosh valid=%v google valid=%v; keywords=%s", sv, gv, kws)
		}
	})
}
