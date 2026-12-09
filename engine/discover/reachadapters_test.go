package discover

import (
	"os"
	"path/filepath"
	"testing"
)

const reachSrc = `package lib

import "net/http"

// Validate looks over a value somebody else decoded.
func Validate(v any) error { return nil }

// Unmarshal fills a destination: it stays a destination.
func Unmarshal(v any) error { return nil }

// Check has its own bytes input, so the interface stays a destination.
func Check(data []byte, v any) error { return nil }

// Handle takes a reply and an error: the error parameter used to crash interface lookup.
func Handle(resp *http.Response, err error) error { return nil }

// NewResponseError reads a reply.
func NewResponseError(resp *http.Response) error { return nil }
`

func TestReachAdapters(t *testing.T) {
	dir := t.TempDir()
	for n, s := range map[string]string{"go.mod": "module example.com/lib\n\ngo 1.22\n", "lib.go": reachSrc} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scan(Options{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	first := map[string]string{}
	for _, tg := range res.Targets {
		if len(tg.Params) > 0 {
			first[tg.Name] = tg.Params[0].Kind
		}
	}
	if first["Validate"] != "anyjson" {
		t.Errorf("Validate: first parameter %q, want anyjson (all: %v)", first["Validate"], first)
	}
	if k, ok := first["Unmarshal"]; ok && k != "anyptr" {
		t.Errorf("Unmarshal: %q, want it left as a destination (anyptr)", k)
	}
	if k, ok := first["Check"]; ok && k != "bytes" {
		t.Errorf("Check: %q, first parameter should stay bytes", k)
	}
	if first["NewResponseError"] != "httpresp" {
		t.Errorf("NewResponseError: %q, want httpresp (all: %v)", first["NewResponseError"], first)
	}
}
