// Harness for toml.Marshal, written from the prepared input file only.
//
// Doc comment: Marshal is a shortcut for Encoder.Encode() with default options.
// The value is either a map decoded from JSON, or a struct with toml tags
// (omitempty, inline, multiline) filled from the same JSON.
//
// Oracle: no panic; Marshal agrees byte for byte with NewEncoder().Encode on
// the same value, including success or error; successful output parses back.
package h10

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

type inner struct {
	X int64   `toml:"x" json:"x"`
	F float64 `toml:"f,omitempty" json:"f"`
}

type doc struct {
	Name  string            `toml:"name" json:"name"`
	Text  string            `toml:"text,multiline" json:"text"`
	List  []string          `toml:"list,omitempty" json:"list"`
	M     map[string]string `toml:"m,inline" json:"m"`
	In    inner             `toml:"in" json:"in"`
	Items []inner           `toml:"items" json:"items"`
	P     *inner            `toml:"p" json:"p"`
}

func FuzzMarshal(f *testing.F) {
	f.Add(byte(0), []byte(`{"a":1,"b":[1,2],"c":{"d":"e"}}`))
	f.Add(byte(1), []byte(`{"name":"n","text":"a\nb","list":["x"],"m":{"k":"v"},"in":{"x":1,"f":2.5},"items":[{"x":1}],"p":{"x":2}}`))
	f.Add(byte(0), []byte(`{"n":null}`))
	f.Fuzz(func(t *testing.T, kind byte, data []byte) {
		var v any
		if kind%2 == 0 {
			var m map[string]any
			if json.Unmarshal(data, &m) != nil {
				return
			}
			v = m
		} else {
			var d doc
			if json.Unmarshal(data, &d) != nil {
				return
			}
			v = d
		}
		got, err1 := toml.Marshal(v)
		var buf bytes.Buffer
		err2 := toml.NewEncoder(&buf).Encode(v)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("Marshal err=%v, Encode err=%v", err1, err2)
		}
		if err1 != nil {
			return
		}
		if !bytes.Equal(got, buf.Bytes()) {
			t.Fatalf("Marshal and Encode differ:\n%s\n---\n%s", got, buf.Bytes())
		}
		var back map[string]any
		if err := toml.Unmarshal(got, &back); err != nil {
			t.Fatalf("output does not parse: %v\n%s", err, got)
		}
	})
}

func TestPositiveControl_Marshal(t *testing.T) {
	out, err := toml.Marshal(doc{Name: "n", In: inner{X: 1}})
	if err != nil || !bytes.Contains(out, []byte("name = 'n'")) {
		t.Fatalf("unexpected: %v %q", err, out)
	}
}
