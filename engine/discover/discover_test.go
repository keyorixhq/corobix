package discover

import (
	"os"
	"path/filepath"
	"testing"
)

const libSrc = `package lib

import (
	"io"
	"os"
)

// Parse decodes a thing.
func Parse(b []byte) (int, error) { return len(b), nil }

// Read reads from r.
func Read(r io.Reader, n int) error { return nil }

// Wipe removes files: must never be driven.
func Wipe(path string) error { return os.Remove(path) }

// Take has a parameter type crbx-fz cannot build.
func ParseChan(c chan int) {}

type Dec struct{ n int }

func (d *Dec) Feed(s string) error { d.n += len(s); return nil }

func hidden(b []byte) {}

// MustParse panics on purpose.
func MustParse(s string) int { return len(s) }

type Bag map[string]string

func (b Bag) Put(k string) { b[k] = k }

type Rec struct{ A string }

func Decode(b []byte) (Rec, error) { return Rec{string(b)}, nil }
func Encode(r Rec) []byte          { return []byte(r.A) }
`

func scan(t *testing.T) *Result {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/lib\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lib.go"), []byte(libSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Scan(Options{Root: dir, Max: 30})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func names(res *Result) map[string]bool {
	m := map[string]bool{}
	for _, t := range res.Targets {
		m[t.ID] = true
	}
	return m
}

func TestScanPicksDrivableFunctions(t *testing.T) {
	got := names(scan(t))
	for _, want := range []string{"lib.Parse", "lib.Read", "lib.Dec.Feed", "lib.Decode"} {
		if !got[want] {
			t.Errorf("expected target %s, got %v", want, got)
		}
	}
	for _, bad := range []string{"lib.Wipe", "lib.ParseChan", "lib.hidden", "lib.MustParse", "lib.Bag.Put"} {
		if got[bad] {
			t.Errorf("%s must not be a target", bad)
		}
	}
}

func TestScanNamesWhyAFunctionWasSkipped(t *testing.T) {
	res := scan(t)
	why := map[string]string{}
	for _, n := range res.Near {
		why[n.Name] = n.Skipped
	}
	if why["Wipe"] == "" {
		t.Errorf("Wipe should be listed as skipped for safety, near=%v", why)
	}
	if why["ParseChan"] == "" {
		t.Errorf("ParseChan should be listed with the reason it cannot be driven, near=%v", why)
	}
}

func TestScanFindsRoundTripPair(t *testing.T) {
	var found bool
	for _, tg := range scan(t).Targets {
		if tg.Pair != nil && tg.Pair.Enc == "Encode" && tg.Pair.Dec == "Decode" {
			found = true
		}
	}
	if !found {
		t.Fatal("Encode/Decode pair not detected")
	}
}

func TestEveryTargetHasReasons(t *testing.T) {
	for _, tg := range scan(t).Targets {
		if len(tg.Reasons) == 0 {
			t.Errorf("%s has no stated reason", tg.ID)
		}
	}
}
