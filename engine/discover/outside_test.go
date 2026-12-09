package discover

import (
	"os"
	"path/filepath"
	"testing"
)

// The name check ("Send", "Delete"...) applies only to a package that imports
// something able to reach outside the process.
func TestSideEffectNameNeedsAnOutsideImport(t *testing.T) {
	for _, c := range []struct {
		name, src string
		fuzzable  bool
	}{
		{"pure", "package lib\n\nfunc Delete(b []byte) []byte { return b }\n", true},
		{"with os", "package lib\n\nimport \"os\"\n\nvar _ = os.Args\n\nfunc Delete(b []byte) []byte { return b }\n", false},
		{"with net", "package lib\n\nimport \"net\"\n\nvar _ net.Addr\n\nfunc Send(b []byte) []byte { return b }\n", false},
	} {
		dir := t.TempDir()
		for n, s := range map[string]string{"go.mod": "module example.com/lib\n\ngo 1.22\n", "lib.go": c.src} {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		res, err := Scan(Options{Root: dir})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(res.Targets) == 1; got != c.fuzzable {
			t.Errorf("%s: fuzzable = %v, want %v", c.name, got, c.fuzzable)
		}
	}
}
