// Package yamlwave1 is a differential across the yaml.v3 family:
//
//	gopkg.in/yaml.v3            v3.0.1   (Keyorix + DashDiag; upstream archived)
//	go.yaml.in/yaml/v3          v3.0.6   (Keyorix + DashDiag pins, see go.mod) — the maintained fork
//	github.com/oasdiff/yaml3    v0.0.16  (no consumer pins it any more, see go.mod) — NOT IN SHIPPED BINARY
//	github.com/oasdiff/yaml     v0.1.3   (no consumer pins it any more, see go.mod) — NOT IN SHIPPED BINARY;
//	                                      JSON-normalising wrapper over yaml3, called with
//	                                      kin-openapi's own DecodeOpts{DisableTimestamps: true}
//
// All four descend from the same parser, so a disagreement means one fork
// changed behaviour: a fix not carried to the others, or a regression. A
// disagreement is a lead to adjudicate against YAML 1.2 / the forks' own
// history, not a finding by itself.
//
// Deliberately excluded: sigs.k8s.io/yaml (built on yaml v2 / YAML 1.1:
// "yes" is a boolean, 0777 is octal, ... — comparing it against the v3
// family would flag spec-version differences on almost every input).
// Existing single-library coverage this does not duplicate: harnesses/libs
// yaml_fuzz_test.go / yaml_tier3_internals_fuzz_test.go (gopkg.in/yaml.v3
// merge/duplicate/coercion rules) and dashdiag-libs viper config targets.
//
// Oracles:
//
//	DIFF(v3-family)   the three yaml.v3-API parsers agree on error-vs-success
//	                  and, on success, on the decoded value (NaN normalised)
//	DIFF(oasdiff/yaml) oasdiff/yaml.Unmarshal agrees with go.yaml.in/yaml/v3
//	                  after both are passed through JSON (skipped when the
//	                  v3 value is not JSON-representable, e.g. non-string keys)
//	plus FuzzGuard and bounded allocation on every parser (alias/anchor
//	amplification is the point of the allocation guard)
package yamlwave1

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"

	oasyaml "github.com/oasdiff/yaml"
	oasyaml3 "github.com/oasdiff/yaml3"
	goyaml "go.yaml.in/yaml/v3"
	gopkgyaml "gopkg.in/yaml.v3"

	"fuzzcorpus/fuzzguard"
)

const maxInput = 4096

// Allocation envelope: yaml.v3's own alias limit lets a legitimate document
// expand to ~400k decoded nodes before it starts enforcing an alias ratio,
// so a few-KB input can legitimately allocate tens of MB. 64 MiB + 16 KiB per
// input byte (= 128 MiB at the 4 KiB cap) sits above that while still
// catching an unbounded expansion.
const (
	allocBaseline = 64 << 20
	allocPerByte  = 16 << 10
)

type parse struct {
	name string
	val  any
	err  error
}

func run(t *testing.T, name string, data []byte, fn func() (any, error)) parse {
	var p parse
	p.name = name
	fuzzguard.FuzzGuard(t.Fatalf, name, func() {
		fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, name, len(data), allocBaseline, allocPerByte, func() {
			p.val, p.err = fn()
		})
	})
	return p
}

// norm makes values comparable: NaN floats become a sentinel (NaN != NaN
// would make DeepEqual report every NaN as a disagreement).
func norm(v any) any {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) {
			return "NaN-sentinel"
		}
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = norm(x[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = norm(e)
		}
		return out
	case map[any]any:
		out := make(map[any]any, len(x))
		for k, e := range x {
			out[norm(k)] = norm(e)
		}
		return out
	}
	return v
}

// jsonify passes a value through JSON, the way oasdiff/yaml presents its
// result. ok=false when v has no JSON form (non-string map keys, NaN, Inf).
func jsonify(v any) (any, bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, false
	}
	return out, true
}

func containsTime(v any) bool {
	switch x := v.(type) {
	case time.Time:
		return true
	case []any:
		for _, e := range x {
			if containsTime(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if containsTime(e) {
				return true
			}
		}
	case map[any]any:
		for k, e := range x {
			if containsTime(k) || containsTime(e) {
				return true
			}
		}
	}
	return false
}

func agree(a, b parse) (bool, string) {
	if (a.err == nil) != (b.err == nil) {
		return false, fmt.Sprintf("%s err=%v, %s err=%v", a.name, a.err != nil, b.name, b.err != nil)
	}
	if a.err != nil {
		return true, ""
	}
	if !reflect.DeepEqual(norm(a.val), norm(b.val)) {
		return false, fmt.Sprintf("%s and %s decoded different values (types %T / %T)", a.name, b.name, a.val, b.val)
	}
	return true, ""
}

var seeds = []string{
	"a: 1\nb: [x, y]\n",
	"k: &a [1, 2]\nl: *a\n",
	"a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\nd: &d [*c, *c]\n",
	"<<: {a: 1}\nb: 2\n",
	"x: !!binary aGVsbG8=\n",
	"t: 2001-12-14t21:59:43.10-05:00\n",
	"n: .nan\ni: -.inf\no: 0o17\nh: 0x1F\n",
	"? [complex, key]\n: v\n",
	"---\na: 1\n---\nb: 2\n",
	"s: |\n  multi\n  line\n",
	"y: yes\nn: no\non: on\n",
	"a: 1\na: 2\n",
	"!!set {a, b}\n",
	"%YAML 1.2\n---\nx: 1\n",
}

func FuzzYAMLv3FamilyDifferential(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxInput {
			return
		}
		pk := run(t, "gopkg.in/yaml.v3", data, func() (any, error) { var v any; err := gopkgyaml.Unmarshal(data, &v); return v, err })
		gy := run(t, "go.yaml.in/yaml/v3", data, func() (any, error) { var v any; err := goyaml.Unmarshal(data, &v); return v, err })
		o3 := run(t, "oasdiff/yaml3", data, func() (any, error) { var v any; err := oasyaml3.Unmarshal(data, &v); return v, err })
		if ok, why := agree(pk, gy); !ok {
			t.Fatalf("DIFF(v3-family): %s", why)
		}
		if ok, why := agree(gy, o3); !ok {
			t.Fatalf("DIFF(v3-family): %s", why)
		}

		oy := run(t, "oasdiff/yaml", data, func() (any, error) {
			var v any
			_, err := oasyaml.Unmarshal(data, &v, oasyaml.DecodeOpts{DisableTimestamps: true})
			return v, err
		})
		if gy.err != nil {
			return // oasdiff/yaml also accepts JSON-only input paths; error parity is not asserted here
		}
		// DisableTimestamps (kin-openapi's setting) keeps date-shaped scalars as
		// strings by design, while go.yaml.in resolves them to time.Time: an
		// intended option difference, so such documents are not compared.
		if containsTime(gy.val) {
			return
		}
		ref, ok := jsonify(gy.val)
		if !ok || oy.err != nil {
			return
		}
		got, ok := jsonify(oy.val)
		if !ok {
			return
		}
		if !reflect.DeepEqual(ref, got) {
			t.Fatalf("DIFF(oasdiff/yaml): JSON-normalised value differs from go.yaml.in/yaml/v3")
		}
	})
}
