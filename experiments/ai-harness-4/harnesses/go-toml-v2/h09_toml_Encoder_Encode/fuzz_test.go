// Harness for toml.Encoder.Encode (AI-HARNESS-4: stronger oracle).
//
// AI-HARNESS-3 only checked that the output parses and that encoding it again
// is idempotent, so an Encode that wrote nothing and returned nil passed (the
// empty document round-trips). This version states what Encode must do from the
// documentation:
//
//   - the document it writes parses back to the value that was encoded: every
//     entry of every table, with nil map entries left out (the documented
//     behaviour for nil values in maps), for every option combination;
//   - a nil inside an array is not supported: Encode returns an error and writes
//     nothing;
//   - Encode(nil) returns an error and writes nothing;
//   - a failing writer makes Encode fail with that writer's error (wrapped);
//   - a plain table never makes Encode fail (a failure there would otherwise be
//     skipped as "unsupported value").
//
// The idempotence check of AI-HARNESS-3 is kept as an extra.
package h09

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

// encodeFn writes v to w with the options picked by mask; the positive control
// passes planted-bug variants through the same oracle.
type encodeFn func(w io.Writer, v any, mask byte) error

func realEncode(w io.Writer, v any, mask byte) error {
	enc := toml.NewEncoder(w)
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
	return enc.Encode(v)
}

// normalize returns the value Encode is documented to keep: nil entries of a
// map are dropped. nilInArray reports a nil element of an array on the way.
func normalize(x any) (out any, nilInArray bool) {
	switch t := x.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, e := range t {
			if e == nil {
				continue
			}
			n, bad := normalize(e)
			nilInArray = nilInArray || bad
			m[k] = n
		}
		return m, nilInArray
	case []any:
		s := make([]any, len(t))
		for i, e := range t {
			if e == nil {
				nilInArray = true
				continue
			}
			n, bad := normalize(e)
			nilInArray = nilInArray || bad
			s[i] = n
		}
		return s, nilInArray
	}
	return x, false
}

var errBoom = errors.New("boom")

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errBoom }

func checkModel(enc encodeFn, v map[string]any, mask byte) error {
	// a plain table must always encode without an error
	var plain bytes.Buffer
	if err := enc(&plain, map[string]any{"a": float64(1)}, mask); err != nil || plain.Len() == 0 {
		return fmt.Errorf("plain table: err %v, %d bytes written", err, plain.Len())
	}
	want, nilInArray := normalize(v)
	var buf bytes.Buffer
	err := enc(&buf, v, mask)
	if nilInArray {
		if err == nil {
			return errors.New("nil inside an array was accepted")
		}
		if buf.Len() != 0 {
			return fmt.Errorf("%d bytes written although Encode failed", buf.Len())
		}
		return nil
	}
	if err != nil {
		return nil // unsupported by the encoder for another reason; nothing to model
	}
	var back map[string]any
	if err := toml.Unmarshal(buf.Bytes(), &back); err != nil {
		return fmt.Errorf("encoder output does not parse: %v\n%s", err, buf.Bytes())
	}
	if back == nil {
		back = map[string]any{}
	}
	if !reflect.DeepEqual(back, want) {
		return fmt.Errorf("document does not hold the encoded value:\nencoded %#v\nparsed  %#v\n%s", want, back, buf.Bytes())
	}
	// idempotence (kept from AI-HARNESS-3)
	var buf2 bytes.Buffer
	if err := enc(&buf2, back, mask); err != nil {
		return fmt.Errorf("re-encoding parsed output failed: %v", err)
	}
	var back2 map[string]any
	if err := toml.Unmarshal(buf2.Bytes(), &back2); err != nil {
		return fmt.Errorf("second output does not parse: %v", err)
	}
	if back2 == nil {
		back2 = map[string]any{}
	}
	if !reflect.DeepEqual(back, back2) {
		return fmt.Errorf("not idempotent:\nfirst  %#v\nsecond %#v", back, back2)
	}
	// a failing writer must surface its error
	if buf.Len() > 0 {
		if err := enc(failWriter{}, v, mask); !errors.Is(err, errBoom) {
			return fmt.Errorf("writer error lost: got %v", err)
		}
	}
	// no value at all is an error and writes nothing
	var none bytes.Buffer
	if err := enc(&none, nil, mask); err == nil || none.Len() != 0 {
		return fmt.Errorf("Encode(nil): err %v, %d bytes written", err, none.Len())
	}
	return nil
}

func FuzzEncoderEncode(f *testing.F) {
	f.Add(byte(0), []byte(`{"a":1,"b":"x","c":[1,2],"d":{"e":true}}`))
	f.Add(byte(3), []byte(`{"t":[{"a":1},{"a":2}],"s":"line\nbreak"}`))
	f.Add(byte(31), []byte(`{"k":{"k":{"k":[[1],["a"]]}}}`))
	f.Add(byte(0), []byte(`{"n":null}`))         // nil map entry is skipped
	f.Add(byte(0), []byte(`{"n":null,"a":1}`))   // ... the rest is kept
	f.Add(byte(0), []byte(`{"l":[1,null,2]}`))   // nil in an array: error
	f.Add(byte(1), []byte(`{"t":{"l":[null]}}`)) // ... also nested
	f.Add(byte(0), []byte(`{}`))                 // empty document
	f.Add(byte(0), []byte(`{"a":{}}`))           // empty table
	f.Add(byte(0), []byte(`{"it's":"it's","":"empty key"}`))
	f.Add(byte(2), []byte(`{"f":1.5,"g":-0.25,"h":1e21,"i":[]}`))
	f.Fuzz(func(t *testing.T, mask byte, data []byte) {
		var v map[string]any
		if err := json.Unmarshal(data, &v); err != nil || v == nil {
			return
		}
		if err := checkModel(realEncode, v, mask); err != nil {
			t.Fatal(err)
		}
	})
}

// The oracle must pass the real Encode and must fire on each planted bug.
func TestPositiveControl_EncoderEncode(t *testing.T) {
	inputs := []string{
		`{"a":1,"b":"x","c":[1,2],"d":{"e":true}}`,
		`{"t":[{"a":1},{"a":2}],"s":"line\nbreak"}`,
		`{"n":null,"a":1}`,
		`{"l":[1,null,2]}`,
		`{"t":{"l":[null]}}`,
		`{}`,
	}
	run := func(enc encodeFn) error {
		for _, in := range inputs {
			var v map[string]any
			if err := json.Unmarshal([]byte(in), &v); err != nil {
				return err
			}
			for _, mask := range []byte{0, 3, 31} {
				if err := checkModel(enc, v, mask); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := run(realEncode); err != nil {
		t.Fatalf("oracle rejects the real Encode: %v", err)
	}
	bugs := map[string]encodeFn{
		"writes nothing and succeeds": func(io.Writer, any, byte) error { return nil },
		"swallows every error": func(w io.Writer, v any, m byte) error {
			_ = realEncode(w, v, m)
			return nil
		},
		"writes although it fails": func(w io.Writer, v any, m byte) error {
			err := realEncode(w, v, m)
			if err != nil {
				_, _ = w.Write([]byte("a = 1\n"))
			}
			return err
		},
		"invents an error on success": func(w io.Writer, v any, m byte) error {
			if err := realEncode(w, v, m); err != nil {
				return err
			}
			return errors.New("toml: cannot write: <nil>")
		},
		"drops the writer error": func(w io.Writer, v any, m byte) error {
			var buf bytes.Buffer
			err := realEncode(&buf, v, m)
			_, _ = w.Write(buf.Bytes())
			return err
		},
		"drops one entry": func(w io.Writer, v any, m byte) error {
			if mp, ok := v.(map[string]any); ok && len(mp) > 0 {
				cp := make(map[string]any, len(mp))
				skip := true
				for k, e := range mp {
					if skip && e != nil {
						skip = false
						continue
					}
					cp[k] = e
				}
				v = cp
			}
			return realEncode(w, v, m)
		},
	}
	for name, bug := range bugs {
		if err := run(bug); err == nil {
			t.Errorf("oracle did not notice the planted bug: %s", name)
		}
	}
}
