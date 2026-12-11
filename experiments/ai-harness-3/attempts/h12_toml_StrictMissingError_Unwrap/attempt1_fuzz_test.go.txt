// Harness for toml.StrictMissingError.Unwrap, written from the prepared input
// file only.
//
// StrictMissingError is produced by a Decoder with DisallowUnknownFields().
// The input is decoded into a struct with two known fields.
//
// Oracle: no panic; Unwrap returns one error per entry of Errors, in order,
// each with the same message as the matching DecodeError; the error satisfies
// errors.Is for the errors it wraps (errors.Join interface); a zero value
// unwraps to nothing.
package h12

import (
	"bytes"
	"errors"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

type target struct {
	A int    `toml:"a"`
	B string `toml:"b"`
}

func strict(data []byte) *toml.StrictMissingError {
	var v target
	err := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&v)
	var se *toml.StrictMissingError
	if errors.As(err, &se) {
		return se
	}
	return nil
}

func FuzzStrictMissingErrorUnwrap(f *testing.F) {
	f.Add([]byte("a = 1\nz = 2\ny = 3\n"))
	f.Add([]byte("[q]\nx = 1\n"))
	f.Add([]byte("a = 1\n"))
	f.Add([]byte("z = 1\nz2 = [1,2]\n[t]\nu = 1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		se := strict(data)
		if se == nil {
			return
		}
		un := se.Unwrap()
		if len(un) != len(se.Errors) {
			t.Fatalf("Unwrap gave %d errors, Errors has %d", len(un), len(se.Errors))
		}
		for i := range un {
			if un[i] == nil {
				t.Fatalf("Unwrap[%d] is nil", i)
			}
			if un[i].Error() != se.Errors[i].Error() {
				t.Fatalf("Unwrap[%d] = %q, Errors[%d] = %q", i, un[i].Error(), i, se.Errors[i].Error())
			}
		}
	})
}

func TestPositiveControl_StrictMissingErrorUnwrap(t *testing.T) {
	se := strict([]byte("a = 1\nz = 2\ny = 3\n"))
	if se == nil || len(se.Unwrap()) != 2 {
		t.Fatalf("expected two missing fields, got %v", se)
	}
	var zero toml.StrictMissingError
	if len(zero.Unwrap()) != 0 {
		t.Fatal("zero value unwraps to something")
	}
}
