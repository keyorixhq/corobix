package jsonschemawave1

import "testing"

// TestCostFilterIsCaseInsensitive: the wrap filter of FuzzJSONSchemaCost must
// see a reference keyword however its case is spelled, because the library
// decodes keys case-insensitively.
func TestCostFilterIsCaseInsensitive(t *testing.T) {
	for _, s := range []string{
		`{"$ref":"#"}`, `{"$reF":"#"}`, `{"$REF":"#"}`, `{"AnYOf":[{"items":{"$reF":"#"}}]}`,
		`{"$DynamicRef":"#m"}`, `{"$ID":"x"}`, `{"$Anchor":"a"}`,
	} {
		if !hasWrapSensitiveKeyword([]byte(s)) {
			t.Errorf("not flagged: %s", s)
		}
	}
	for _, s := range []string{`{"type":"string"}`, `{"anyOf":[{"items":{"type":"array"}}]}`, `{"properties":{"ref":{}}}`} {
		if hasWrapSensitiveKeyword([]byte(s)) {
			t.Errorf("over-broad: %s", s)
		}
	}
}
