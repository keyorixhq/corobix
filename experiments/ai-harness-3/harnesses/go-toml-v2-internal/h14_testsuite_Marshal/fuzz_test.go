// Harness for testsuite.Marshal, written from the prepared input file only.
//
// Doc comment: Marshal is a helper for calling toml.Marshal, kept only to
// avoid package import loops. Differential oracle: for the same value both
// return the same bytes and the same success/failure. The value is a map
// decoded from JSON. No panic.
//
// This package lives under internal/, so the harness is compiled inside a
// copy of the module (see ops/ai-harness-3/compile.sh).
package h14

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/internal/testsuite"
)

func FuzzTestsuiteMarshal(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":[1,2],"c":{"d":"e"}}`))
	f.Add([]byte(`{"n":null}`))
	f.Add([]byte(`{"t":[{"a":1},{"a":2}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var m map[string]any
		if json.Unmarshal(data, &m) != nil {
			return
		}
		a, errA := testsuite.Marshal(m)
		b, errB := toml.Marshal(m)
		if (errA == nil) != (errB == nil) {
			t.Fatalf("testsuite err=%v, toml err=%v", errA, errB)
		}
		if errA == nil && !bytes.Equal(a, b) {
			t.Fatalf("outputs differ:\n%s\n---\n%s", a, b)
		}
	})
}

func TestPositiveControl_TestsuiteMarshal(t *testing.T) {
	out, err := testsuite.Marshal(map[string]any{"a": int64(1)})
	if err != nil || !bytes.Contains(out, []byte("a = 1")) {
		t.Fatalf("unexpected: %v %q", err, out)
	}
}
