package discover

import (
	"os"
	"path/filepath"
	"testing"
)

const chainSrc = `package lib

import "errors"

type Doc struct {
	raw  []byte
	meta map[string]string
}

// Parse builds a Doc from bytes.
func Parse(b []byte) (*Doc, error) {
	if len(b) == 0 {
		return nil, errors.New("empty")
	}
	return &Doc{raw: b, meta: map[string]string{}}, nil
}

// ParseAll is a worse producer than Parse and must not win.
func ParseAll(b []byte) (*Doc, error) { return Parse(b) }

// Verify has no parameters: its input is the Doc that Parse built.
func (d *Doc) Verify() error { return nil }

// Unlock takes a secret on top of the Doc.
func (d *Doc) Unlock(psk []byte) ([]byte, error) { return psk, nil }

// Count needs a Doc but nothing says how to get one: no producer for Other.
type Other struct{ m map[int]int }

func (o *Other) Count() int { return len(o.m) }
`

func chainScan(t *testing.T) (*Result, map[string]InvEntry) {
	t.Helper()
	dir := t.TempDir()
	for n, s := range map[string]string{"go.mod": "module example.com/lib\n\ngo 1.22\n", "lib.go": chainSrc} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scan(Options{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := BuildInventory(res, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]InvEntry{}
	for _, e := range inv.Symbols {
		m[e.ID] = e
	}
	return res, m
}

func TestChainedTargets(t *testing.T) {
	res, inv := chainScan(t)
	got := map[string]string{}
	kind := map[string]string{}
	for _, tg := range res.Targets {
		got[tg.ID] = tg.Producer
		kind[tg.ID] = tg.ProducerKind
	}
	for _, id := range []string{"lib.Doc.Verify", "lib.Doc.Unlock"} {
		if got[id] != "Parse" || kind[id] != "bytes" {
			t.Errorf("%s: producer %q kind %q, want Parse/bytes (all: %v)", id, got[id], kind[id], got)
		}
		if inv[id].Status != StatusFuzzable {
			t.Errorf("%s must be fuzzable in the inventory: %+v", id, inv[id])
		}
	}
	if _, ok := got["lib.Other.Count"]; ok {
		t.Error("a type without a producer must stay unreachable, not guessed")
	}
	if inv["lib.Other.Count"].Status != StatusNotFuzzable {
		t.Errorf("Other.Count: %+v", inv["lib.Other.Count"])
	}
	if got["lib.ParseAll"] != "" {
		t.Error("a plain function is not chained")
	}
}
