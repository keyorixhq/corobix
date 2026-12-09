package discover

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExplainLoadNamesTheCause(t *testing.T) {
	for _, c := range []struct {
		name, raw, cause, mention string
	}{
		{"yaml.v3 as checked out",
			"err: exit status 1: stderr: go: gopkg.in/check.v1@v0.0.0-20161208181325-20d25e280405: missing go.sum entry for go.mod file; to add it:\n\tgo mod download gopkg.in/check.v1\n",
			CauseLibrary, "go mod download gopkg.in/check.v1"},
		{"dependency without go.sum entry", "could not import github.com/google/uuid (invalid package name: \"\")", CauseLibrary, "go mod download"},
		{"go.mod out of date", "go: updates to go.mod needed; to update it:\n\tgo mod tidy", CauseLibrary, "go mod tidy"},
		{"missing module", "no required module provides package github.com/x/y; to add it:", CauseLibrary, "go mod tidy"},
		{"no buildable file", "package x: build constraints exclude all Go files in /tmp/x", CauseLibrary, "GOOS"},
		{"old go", "go: go.mod requires go >= 1.26.0 (running go 1.22.1; GOTOOLCHAIN=local)", CauseEnvironment, "install the Go version"},
		{"go missing", "err: fork/exec /opt/homebrew/bin/go: no such file or directory: stderr: ", CauseEnvironment, "on PATH"},
		{"network", "go: github.com/a/b@v1.0.0: Get \"https://proxy.golang.org/x\": dial tcp: lookup proxy.golang.org: no such host", CauseEnvironment, "network"},
		{"something else", "go: weather is bad", CauseUnknown, ""},
	} {
		e := ExplainLoad(c.raw)
		if e.Cause != c.cause {
			t.Errorf("%s: cause %q, want %q", c.name, e.Cause, c.cause)
		}
		if !strings.Contains(e.Error(), c.mention) {
			t.Errorf("%s: message lacks %q: %s", c.name, c.mention, e)
		}
		if !strings.HasPrefix(e.Error(), "loading packages:") {
			t.Errorf("%s: message must keep the prefix: %s", c.name, e)
		}
	}
}

// A module whose go.sum lacks an entry must come back from Scan with the cause
// named, not as go's raw error.
func TestScanExplainsAMissingGoSum(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/m\n\ngo 1.22\n\nrequire github.com/google/uuid v1.6.0\n",
		"m.go":   "package m\n\nimport _ \"github.com/google/uuid\"\n\nfunc F(b []byte) int { return len(b) }\n",
	}
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GOFLAGS", "-mod=readonly")
	t.Setenv("GOPROXY", "off")
	_, err := Scan(Options{Root: dir})
	if err == nil {
		t.Skip("go loaded the module anyway (the entry was in the module cache)")
	}
	le, ok := err.(*LoadError)
	if !ok {
		t.Fatalf("want a *LoadError, got %T: %v", err, err)
	}
	if le.Cause == CauseUnknown {
		t.Errorf("cause not named: %v", err)
	}
}
