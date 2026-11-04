package yamlwave1

import (
	"reflect"
	"testing"

	oasyaml "github.com/oasdiff/yaml"
	goyaml "go.yaml.in/yaml/v3"
)

// TestOracleCalibration shows each comparison can fire on a real difference.
//
//   - DIFF(oasdiff/yaml): a date-shaped scalar is time.Time in go.yaml.in and
//     a string in oasdiff/yaml with DisableTimestamps. The JSON-normalised
//     comparison must see the difference, which is exactly why the fuzz
//     target skips documents containing time.Time.
//   - DIFF(v3-family): agree() must report a value difference (int vs
//     float) and an error-vs-success difference, and stay quiet on equal
//     values including NaN.
func TestOracleCalibration(t *testing.T) {
	doc := []byte("t: 2001-12-14\n")
	var g any
	if err := goyaml.Unmarshal(doc, &g); err != nil {
		t.Fatal(err)
	}
	if !containsTime(g) {
		t.Fatal("expected go.yaml.in to resolve a timestamp (premise of the skip)")
	}
	var o any
	if _, err := oasyaml.Unmarshal(doc, &o, oasyaml.DecodeOpts{DisableTimestamps: true}); err != nil {
		t.Fatal(err)
	}
	gj, ok1 := jsonify(g)
	oj, ok2 := jsonify(o)
	if !ok1 || !ok2 || reflect.DeepEqual(gj, oj) {
		t.Fatal("DIFF(oasdiff/yaml) comparison blind to a known representation difference")
	}

	if ok, _ := agree(parse{name: "a", val: map[string]any{"x": 1}}, parse{name: "b", val: map[string]any{"x": 1.0}}); ok {
		t.Fatal("agree() blind to int vs float")
	}
	if ok, _ := agree(parse{name: "a", val: 1}, parse{name: "b", err: errFake{}}); ok {
		t.Fatal("agree() blind to error vs success")
	}
	nan := map[string]any{"n": nanValue()}
	if ok, why := agree(parse{name: "a", val: nan}, parse{name: "b", val: map[string]any{"n": nanValue()}}); !ok {
		t.Fatalf("agree() false positive on NaN: %s", why)
	}
}

type errFake struct{}

func (errFake) Error() string { return "fake" }

func nanValue() float64 {
	var v any
	_ = goyaml.Unmarshal([]byte(".nan"), &v)
	return v.(float64)
}
