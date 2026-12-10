// Harness for testsuite.ValueToTaggedJSON, written from the prepared input file
// only.
//
// The caller in the module's tests passes a document decoded by the library
// into `any`; the same is done here from fuzz bytes treated as TOML.
//
// Oracle: no panic; success gives valid JSON in which every scalar is wrapped
// as an object with exactly the string keys "type" and "value", and the type
// names are in the set the tagged format uses; no bare scalar leaks through.
//
// Internal package: compiled inside a copy of the module.
package h15

import (
	"encoding/json"
	"testing"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/internal/testsuite"
)

var types = map[string]bool{
	"string": true, "integer": true, "float": true, "bool": true,
	"datetime": true, "datetime-local": true, "date-local": true, "time-local": true,
}

func isLeaf(m map[string]any) bool {
	if len(m) != 2 {
		return false
	}
	_, hasT := m["type"].(string)
	_, hasV := m["value"].(string)
	return hasT && hasV
}

func check(v any) string {
	switch x := v.(type) {
	case map[string]any:
		if isLeaf(x) {
			if !types[x["type"].(string)] {
				return "unknown type " + x["type"].(string)
			}
			return ""
		}
		for _, c := range x {
			if r := check(c); r != "" {
				return r
			}
		}
	case []any:
		for _, c := range x {
			if r := check(c); r != "" {
				return r
			}
		}
	default:
		return "bare scalar in tagged output"
	}
	return ""
}

func FuzzValueToTaggedJSON(f *testing.F) {
	f.Add([]byte("a = 1\nb = 'x'\nc = [1, 2]\n[t]\nd = 1979-05-27T07:32:00Z\n"))
	f.Add([]byte("f = 1.5\nb = true\nld = 1979-05-27\nlt = 07:32:00\n"))
	f.Add([]byte("[[arr]]\nx = 1\n[[arr]]\nx = 2\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var doc map[string]any
		if toml.Unmarshal(data, &doc) != nil {
			return
		}
		out, err := testsuite.ValueToTaggedJSON(doc)
		if err != nil {
			return
		}
		var tree any
		if err := json.Unmarshal(out, &tree); err != nil {
			t.Fatalf("output is not JSON: %v\n%s", err, out)
		}
		if r := check(tree); r != "" {
			t.Fatalf("%s:\n%s", r, out)
		}
	})
}

func TestPositiveControl_ValueToTaggedJSON(t *testing.T) {
	out, err := testsuite.ValueToTaggedJSON(map[string]any{"a": int64(1)})
	if err != nil {
		t.Fatal(err)
	}
	var tree any
	if err := json.Unmarshal(out, &tree); err != nil || check(tree) != "" {
		t.Fatalf("unexpected output %s (%v)", out, err)
	}
}
