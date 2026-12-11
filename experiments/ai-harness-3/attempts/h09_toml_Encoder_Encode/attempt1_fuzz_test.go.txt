// Harness for toml.Encoder.Encode, written from the prepared input file only.
//
// The value is a Go value decoded from fuzz bytes as JSON (map/slice/string/
// float64/bool; nil values appear too, which the doc says are not supported and
// must give an error). A bit mask picks the encoder options named in the test
// calls and the doc (tables inline, arrays multiline, indent, marshaler
// interface).
//
// Oracle: no panic; on success the output parses back as TOML; encoding what
// was parsed back gives a document that parses to the same value (idempotence).
package h09

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func encode(v any, mask byte) ([]byte, error) {
	var buf bytes.Buffer
	enc := toml.NewEncoder(&buf)
	if mask&1 != 0 {
		enc.SetTablesInline(true)
	}
	if mask&2 != 0 {
		enc.SetArraysMultiline(true)
	}
	if mask&4 != 0 {
		enc.SetIndentTables(true)
	}
	if mask&8 != 0 {
		enc.SetIndentSymbol("  ")
	}
	if mask&16 != 0 {
		enc.EnableMarshalerInterface()
	}
	err := enc.Encode(v)
	return buf.Bytes(), err
}

func FuzzEncoderEncode(f *testing.F) {
	f.Add(byte(0), []byte(`{"a":1,"b":"x","c":[1,2],"d":{"e":true}}`))
	f.Add(byte(3), []byte(`{"t":[{"a":1},{"a":2}],"s":"line\nbreak"}`))
	f.Add(byte(31), []byte(`{"k":{"k":{"k":[[1],["a"]]}}}`))
	f.Add(byte(0), []byte(`{"n":null}`))
	f.Add(byte(0), []byte(`{"it's":"it's"}`))
	f.Fuzz(func(t *testing.T, mask byte, data []byte) {
		var v map[string]any
		if err := json.Unmarshal(data, &v); err != nil {
			return
		}
		out, err := encode(v, mask)
		if err != nil {
			return
		}
		var back map[string]any
		if err := toml.Unmarshal(out, &back); err != nil {
			t.Fatalf("encoder output does not parse: %v\n%s", err, out)
		}
		out2, err := encode(back, mask)
		if err != nil {
			t.Fatalf("re-encoding parsed output failed: %v\n%s", err, out)
		}
		var back2 map[string]any
		if err := toml.Unmarshal(out2, &back2); err != nil {
			t.Fatalf("second output does not parse: %v\n%s", err, out2)
		}
		if !reflect.DeepEqual(back, back2) {
			t.Fatalf("not idempotent:\nfirst  %#v\nsecond %#v", back, back2)
		}
	})
}

func TestPositiveControl_EncoderEncode(t *testing.T) {
	out, err := encode(map[string]any{"a": int64(1), "b": "x"}, 0)
	if err != nil || !bytes.Contains(out, []byte("a = 1")) {
		t.Fatalf("unexpected: %v %q", err, out)
	}
	if _, err := encode(map[string]any{"n": nil}, 0); err == nil {
		t.Fatal("nil value accepted although the doc says unsupported")
	}
}
