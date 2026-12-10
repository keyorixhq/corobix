// Harness for jwt.MapClaims.GetAudience, written from the prepared input file
// only.
//
// The map comes from decoding fuzz bytes as JSON. Oracle: no panic; on success
// the result matches an independent reading of "aud" (string -> one element;
// array of strings -> same elements; absent/null -> empty); on error "aud" must
// be of an unsupported shape (number, object, bool, array with non-strings).
package h19

import (
	"encoding/json"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// want is an independent model of the documented behaviour.
func want(v any, present bool) (out []string, ok bool) {
	if !present || v == nil {
		return nil, true
	}
	switch a := v.(type) {
	case string:
		return []string{a}, true
	case []any:
		for _, e := range a {
			s, isStr := e.(string)
			if !isStr {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

func FuzzMapClaimsGetAudience(f *testing.F) {
	f.Add([]byte(`{"aud":"a"}`))
	f.Add([]byte(`{"aud":["a","b"]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"aud":null}`))
	f.Add([]byte(`{"aud":1}`))
	f.Add([]byte(`{"aud":["a",2]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var m jwt.MapClaims
		if err := json.Unmarshal(data, &m); err != nil {
			return
		}
		got, err := m.GetAudience()
		v, present := m["aud"]
		exp, ok := want(v, present)
		if ok != (err == nil) {
			t.Fatalf("aud=%#v: model ok=%v but err=%v", v, ok, err)
		}
		if err != nil {
			return
		}
		if len(got) != len(exp) {
			t.Fatalf("aud=%#v: got %v want %v", v, got, exp)
		}
		for i := range exp {
			if got[i] != exp[i] {
				t.Fatalf("aud=%#v: got %v want %v", v, got, exp)
			}
		}
	})
}

func TestPositiveControl_MapClaimsGetAudience(t *testing.T) {
	got, err := jwt.MapClaims{"aud": []any{"a", "b"}}.GetAudience()
	if err != nil || len(got) != 2 || got[1] != "b" {
		t.Fatalf("unexpected: %v %v", got, err)
	}
	if _, err := (jwt.MapClaims{"aud": 5.0}).GetAudience(); err == nil {
		t.Fatal("numeric aud accepted")
	}
}
