package harness_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
)

// Parameter shapes the generator could not drive before the recall benchmark
// showed it (13 of 20 known bugs were out of reach): an empty-interface
// destination, a variadic list of strings, a slice of a named string type, and
// the narrow io reader interfaces a bytes.Reader satisfies.
const reachSrc = `package lib

import "io"

type Alg string

type Option func(*int)

// Unmarshal decodes into out.
func Unmarshal(in []byte, out interface{}) error {
	if len(in) > 0 && in[0] == 'x' {
		_ = out
	}
	return nil
}

// Get walks keys into data.
func Get(data []byte, keys ...string) []byte {
	if len(keys) > 0 && len(data) > 0 {
		return data[:len(keys[0])%len(data)]
	}
	return data
}

// Parse takes a list of algorithms of a named string type.
func Parse(s string, algs []Alg) error {
	for _, a := range algs {
		_ = a
	}
	return nil
}

// ReadFrom takes a seekable reader.
func ReadFrom(r io.ReadSeeker) error {
	var b [4]byte
	_, err := r.Read(b[:])
	return err
}

// Delete removes keys from data: an operation on a value, no outside effect.
func Delete(data []byte, keys ...string) []byte { return data }

// Dec reads from an io.Reader handed to its constructor: the input reaches Decode through NewDecoder.
type Dec struct{ r io.Reader }

func NewDecoder(r io.Reader) *Dec { return &Dec{r} }

func (d *Dec) Decode(v interface{}) error {
	var b [8]byte
	_, err := d.r.Read(b[:])
	return err
}

// Apply has a variadic tail the generator cannot build: it is left out.
func Apply(data []byte, opts ...Option) int { return len(data) }

// Show takes a value of an interface with methods: still not supported.
func Show(data []byte, s interface{ String() string }) {}
`

func TestReachNewParameterShapes(t *testing.T) {
	dir := t.TempDir()
	for n, s := range map[string]string{"go.mod": "module example.com/lib\n\ngo 1.22\n", "lib.go": reachSrc} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := discover.Scan(discover.Options{Root: dir, Max: 0})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string][]string{}
	for _, tg := range res.Targets {
		for _, p := range tg.Params {
			kinds[tg.Name] = append(kinds[tg.Name], p.Kind)
		}
	}
	want := map[string][]string{
		"Unmarshal": {"bytes", "anyptr"},
		"Get":       {"bytes", "strings"},
		"Parse":     {"string", "strings"},
		"ReadFrom":  {"reader"},
		"Apply":     {"bytes"},
		"Delete":    {"bytes", "strings"},
	}
	for name, ks := range want {
		got := kinds[name]
		if len(got) != len(ks) {
			t.Errorf("%s: parameter kinds %v, want %v", name, got, ks)
			continue
		}
		for i := range ks {
			if got[i] != ks[i] {
				t.Errorf("%s: parameter kinds %v, want %v", name, got, ks)
			}
		}
	}
	found := false
	for _, tg := range res.Targets {
		if tg.Name == "Decode" && tg.Producer == "NewDecoder" && tg.ProducerKind == "reader" {
			found = true
		}
	}
	if !found {
		t.Error("Dec.Decode should be reached through NewDecoder(io.Reader)")
	}
	if _, ok := kinds["Show"]; ok {
		t.Error("Show must stay unfuzzable: an interface with methods has no generator")
	}

	if err := harness.Generate(dir, res.Targets, harness.Options{}); err != nil {
		t.Fatal(err)
	}
	harness.Validate(dir, res.Targets, nil)
	for _, tg := range res.Targets {
		if tg.Status == harness.StatusRejected {
			t.Errorf("%s: harness rejected: %s", tg.ID, tg.StatusNote)
		}
	}
}
