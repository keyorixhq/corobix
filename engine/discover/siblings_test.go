package discover

import (
	"os"
	"path/filepath"
	"testing"
)

const siblingSrc = `package lib

import "errors"

type Doc struct{ N int }

// Parse and ParseString are two forms of one entry point.
func Parse(b []byte) (*Doc, error)       { return &Doc{len(b)}, nil }
func ParseString(s string) (*Doc, error) { return &Doc{len(s)}, errors.New("x") }

// Only the Bytes and String forms exist: still a pair.
func CountBytes(b []byte) int   { return len(b) }
func CountString(s string) int  { return len(s) }

// Same name pattern, different results: not siblings.
func Load(b []byte) int          { return len(b) }
func LoadString(s string) string { return s }

// An extra parameter: not siblings.
func Dump(b []byte) int           { return len(b) }
func DumpString(s string, n int) int { return len(s) + n }

// Different error position count: not siblings.
func Open(b []byte) (int, error) { return 0, nil }
func OpenString(s string) error  { return nil }

// A variadic or generic form is left alone.
func Cut(b []byte) int           { return len(b) }
func CutString(s ...string) int  { return len(s) }

// Error only.
func Check(b []byte) error         { return nil }
func CheckString(s string) error   { return nil }

// Unexported forms never count.
func Walk(b []byte) int  { return len(b) }
func walkString(s string) int { return len(s) }
`

func siblings(t *testing.T) map[string]*struct {
	enc, dec, a, b string
	results        int
	errLast        bool
} {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/lib\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lib.go"), []byte(siblingSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Scan(Options{Root: dir, Max: 100})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*struct {
		enc, dec, a, b string
		results        int
		errLast        bool
	}{}
	for _, tg := range res.Targets {
		if tg.Pair == nil || tg.Pair.Shape != "sibling" {
			continue
		}
		out[tg.ID] = &struct {
			enc, dec, a, b string
			results        int
			errLast        bool
		}{tg.Pair.Enc, tg.Pair.Dec, tg.Pair.DataKind, tg.Pair.DataKindB, tg.Pair.Results, tg.Pair.ErrLast}
		if tg.Class != "sibling" || len(tg.Reasons) == 0 || tg.Params[0].Kind != tg.Pair.DataKind {
			t.Errorf("%s: class %q reasons %v params %+v", tg.ID, tg.Class, tg.Reasons, tg.Params)
		}
	}
	return out
}

func TestSiblingsOnlyForMatchingForms(t *testing.T) {
	got := siblings(t)
	want := map[string]bool{
		"lib.Sibling(Parse,ParseString)":      true,
		"lib.Sibling(CountBytes,CountString)": true,
		"lib.Sibling(Check,CheckString)":      true,
	}
	for id := range want {
		if got[id] == nil {
			t.Errorf("missing %s", id)
		}
	}
	for id := range got {
		if !want[id] {
			t.Errorf("unexpected sibling pair %s", id)
		}
	}
	if p := got["lib.Sibling(Parse,ParseString)"]; p != nil && (p.a != "bytes" || p.b != "string" || p.results != 1 || !p.errLast) {
		t.Errorf("Parse/ParseString described as %+v", *p)
	}
	if p := got["lib.Sibling(Check,CheckString)"]; p != nil && (p.results != 0 || !p.errLast) {
		t.Errorf("an error-only pair described as %+v", *p)
	}
	if p := got["lib.Sibling(CountBytes,CountString)"]; p != nil && (p.results != 1 || p.errLast) {
		t.Errorf("a plain pair described as %+v", *p)
	}
}
