// Harness for toml.DecodeError.Key, written from the prepared input file only.
//
// DecodeError has unexported state and no constructor, so values are obtained
// the way callers do: decode fuzz bytes into several target shapes and take the
// error through errors.As.
//
// Oracle: no panic; Key() is deterministic (two calls equal); the key is a
// sequence of strings; Position() row and column are >= 1 when present; the
// error text is non-empty.
package h11

import (
	"errors"
	"reflect"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

type server struct {
	Host string `toml:"host"`
	Port int    `toml:"port"`
}

type target struct {
	Server server            `toml:"server"`
	Tags   []string          `toml:"tags"`
	M      map[string]string `toml:"m"`
}

func decodeErr(kind byte, data []byte) *toml.DecodeError {
	var err error
	switch kind % 3 {
	case 0:
		var v target
		err = toml.Unmarshal(data, &v)
	case 1:
		var v map[string]any
		err = toml.Unmarshal(data, &v)
	default:
		var v struct{ Port int }
		err = toml.Unmarshal(data, &v)
	}
	var de *toml.DecodeError
	if errors.As(err, &de) {
		return de
	}
	return nil
}

func FuzzDecodeErrorKey(f *testing.F) {
	f.Add(byte(0), []byte("[server]\nport = \"x\"\n"))
	f.Add(byte(0), []byte("tags = 1\n"))
	f.Add(byte(1), []byte("a = 1\na = 2\n"))
	f.Add(byte(1), []byte("[a]\n[a]\n"))
	f.Add(byte(2), []byte("Port = true\n"))
	f.Fuzz(func(t *testing.T, kind byte, data []byte) {
		de := decodeErr(kind, data)
		if de == nil {
			return
		}
		k1, k2 := de.Key(), de.Key()
		if !reflect.DeepEqual(k1, k2) {
			t.Fatalf("Key not deterministic: %v vs %v", k1, k2)
		}
		for _, part := range k1 {
			_ = len(part)
		}
		row, col := de.Position()
		if row < 1 || col < 1 {
			t.Fatalf("position %d:%d out of range for %v", row, col, de)
		}
		if de.Error() == "" {
			t.Fatal("empty error text")
		}
	})
}

func TestPositiveControl_DecodeErrorKey(t *testing.T) {
	de := decodeErr(0, []byte("[server]\nport = \"x\"\n"))
	if de == nil {
		t.Fatal("no DecodeError produced")
	}
	if got := de.Key(); !reflect.DeepEqual([]string(got), []string{"server", "port"}) {
		t.Fatalf("key = %v", got)
	}
}
