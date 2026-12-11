package features

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func corpus(v string) string { return fmt.Sprintf("go test fuzz v1\n[]byte(%q)\n", v) }

func sum(v string) string {
	s := sha256.Sum256([]byte(v))
	return hex.EncodeToString(s[:])
}

func TestCollectLayouts(t *testing.T) {
	d := t.TempDir()
	engine, runner, bundle, copyOf := "engine-input-\x00-one", "runner-input-two", "bundle-input-three", "engine-input-\x00-one"
	put(t, filepath.Join(d, "a/.crbx-fz/harness/x/testdata/fuzz/FuzzEngine/aaaa"), corpus(engine))
	put(t, filepath.Join(d, "findings/FuzzRunner/20261201T101112Z/bbbb"), corpus(runner))
	b := filepath.Join(d, "spool/proj/pkg/FuzzBundle/cccc")
	put(t, filepath.Join(b, "cccc"), corpus(bundle))
	put(t, filepath.Join(b, "meta.txt"), "input_mtime=2026-11-30T08:00:00Z\n--- failure (first log) ---\n--- FAIL: FuzzBundle\n panic: runtime error: index out of range [3] with length 1\n")
	put(t, filepath.Join(b, "logs/run.log"), "not an input\n")
	// The same input a second time, for the same target (the lane mirror).
	put(t, filepath.Join(d, "lane/FuzzEngine/0123456789ab/aaaa"), corpus(copyOf))

	s, err := Collect([]string{d}, Options{DefectID: "D-7"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Row{}
	for _, r := range s.Rows {
		got[r.Target] = r
	}
	if len(s.Rows) != 3 || s.Skipped != 2 || s.WholeFile != 0 {
		t.Fatalf("rows %d skipped %d whole %d", len(s.Rows), s.Skipped, s.WholeFile)
	}
	e := got["FuzzEngine"]
	if e.SHA256 != sum(engine) || e.Length != len(engine) || e.Class != "unclassified" || e.Oracle != "" || e.FoundAt == "" || e.DefectID != "D-7" {
		t.Errorf("engine row: %+v", e)
	}
	if r := got["FuzzRunner"]; r.SHA256 != sum(runner) || r.FoundAt != "2026-12-01T10:11:12Z" {
		t.Errorf("runner row: %+v", r)
	}
	if r := got["FuzzBundle"]; r.Class != "panic-index" || r.Oracle != "panic" || r.FoundAt != "2026-11-30T08:00:00Z" {
		t.Errorf("bundle row: %+v", r)
	}
}

func TestManifest(t *testing.T) {
	d := t.TempDir()
	in := "manifest-input-value"
	put(t, filepath.Join(d, "in/raw.bin"), in)
	m := filepath.Join(d, "m.json")
	put(t, m, fmt.Sprintf(`[{"sha256":%q,"defect_id":"CVE-X/1","class":"timeout","target":"pkg.Parse","found_at":"2026-12-02"},{"sha256":%q}]`, sum(in), sum("absent")))
	es, err := ReadManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Collect([]string{filepath.Join(d, "in/raw.bin")}, Options{DefectID: "fallback", Manifest: es})
	if err != nil {
		t.Fatal(err)
	}
	want := Row{SHA256: sum(in), Length: len(in), Class: "timeout", Oracle: "timeout", Target: "pkg.Parse", FoundAt: "2026-12-02", DefectID: "CVE-X/1"}
	if len(s.Rows) != 1 || s.Rows[0] != want || s.Unmatched != 1 || s.WholeFile != 1 {
		t.Fatalf("rows %+v unmatched %d whole %d", s.Rows, s.Unmatched, s.WholeFile)
	}
	put(t, m, `[{"sha256":"nothex"}]`)
	if _, err := ReadManifest(m); err == nil {
		t.Error("bad sha256 accepted")
	}
}

// A multi-argument corpus file is hashed as stored, and its values are still
// searched for in the output.
func TestMultiArgumentCorpusFile(t *testing.T) {
	d := t.TempDir()
	secret := "second-argument-fixture-value"
	content := fmt.Sprintf("go test fuzz v1\nint(3)\nstring(%q)\n", secret)
	p := filepath.Join(d, "testdata/fuzz/FuzzTwo/dddd")
	put(t, p, content)
	s, err := Collect([]string{d}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Rows) != 1 || s.Rows[0].SHA256 != sum(content) || s.WholeFile != 1 {
		t.Fatalf("%+v", s)
	}
	s.Rows[0].DefectID = secret
	if err := s.Write(&bytes.Buffer{}, TSV); err == nil {
		t.Error("a value of a multi-argument file got out")
	}
}

// A crasher that is a date or a hash must not make the export refuse itself.
func TestNoFalseAlarmOnComputedColumns(t *testing.T) {
	d := t.TempDir()
	put(t, filepath.Join(d, "findings/FuzzTime/20261201T101112Z/a"), corpus("2026-12-01T10:11:12Z"))
	put(t, filepath.Join(d, "findings/FuzzTime/20261201T101112Z/b"), corpus("unclassified"))
	s, err := Collect([]string{d}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var w bytes.Buffer
	if err := s.Write(&w, JSON); err != nil {
		t.Fatal(err)
	}
	var rows []Row
	if err := json.Unmarshal(w.Bytes(), &rows); err != nil || len(rows) != 2 || strings.Contains(w.String(), "go test fuzz") {
		t.Fatalf("%v %d rows", err, len(rows))
	}
}
