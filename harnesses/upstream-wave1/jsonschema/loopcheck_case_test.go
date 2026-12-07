package jsonschemawave1

import "testing"

// The jsonschema-go-1 pre-check must see the spellings encoding/json accepts.
func TestLoopCheckKeywordCase(t *testing.T) {
	for _, c := range []struct {
		schema string
		loop   bool
		anal   bool
	}{
		{`{"$ref":"#"}`, true, true},
		{`{"$REF":"#"}`, true, true},
		{`{"$Ref":"#"}`, true, true},
		{`{"ALLOF":[{"$ref":"#"}]}`, true, true},
		{`{"$ref":"#","$REF":"#"}`, false, false},          // two spellings: not analysed
		{`{"PROPERTIES":{"a":{"$REF":"#"}}}`, false, true}, // consumes the instance
		{`{"type":"string"}`, false, true},
	} {
		loop, anal := nonConsumingRefLoop([]byte(c.schema))
		if loop != c.loop || anal != c.anal {
			t.Errorf("%s: loop=%v analyzable=%v, want %v %v", c.schema, loop, anal, c.loop, c.anal)
		}
	}
}
