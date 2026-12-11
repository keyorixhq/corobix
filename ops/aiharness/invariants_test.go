package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var modelClientMarkers = []string{"anthropic", "openai", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ops/aiharness"}

// scanForMarkers lists Go sources (not tests: a test may name a key to prove it is scrubbed) and go.mod files under dir that name a model
// client, a key or this tool (case-insensitive).
func scanForMarkers(dir string) []string {
	var hit []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") || !(strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "go.mod") || strings.HasSuffix(p, "go.sum")) {
			return nil
		}
		b, _ := os.ReadFile(p)
		low := strings.ToLower(string(b))
		for _, m := range modelClientMarkers {
			if strings.Contains(low, strings.ToLower(m)) {
				hit = append(hit, p+": "+m)
			}
		}
		return nil
	})
	return hit
}

func TestEngineHasNoModelClient(t *testing.T) {
	if hit := scanForMarkers("../../engine"); len(hit) > 0 {
		t.Errorf("the engine names a model client, a key or this tool: %v", hit)
	}
}

// The guard above must fire on a tree that has the defect.
func TestModelClientScannerFires(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "x.go"), "package x\n\nconst u = \"https://api.anthropic.com/v1/messages\"\n")
	if len(scanForMarkers(dir)) == 0 {
		t.Fatal("scanner missed a model client")
	}
}

// The tool itself has no dependency and imports no network package.
func TestToolHasNoNetworkImportAndNoDependency(t *testing.T) {
	b, _ := os.ReadFile("go.mod")
	if strings.Contains(string(b), "require") {
		t.Error("go.mod has a dependency")
	}
	ents, _ := os.ReadDir(".")
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, _ := os.ReadFile(e.Name())
		if strings.Contains(importsOf(string(src)), "\"net") {
			t.Errorf("%s imports a net package", e.Name())
		}
	}
}

// importsOf returns the import block of a source file.
func importsOf(src string) string {
	i := strings.Index(src, "import (")
	if i < 0 {
		return ""
	}
	j := strings.Index(src[i:], ")")
	return src[i : i+j+1]
}
