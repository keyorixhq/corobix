package vdiff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const marker = "SECRET-INPUT-BYTES-0123"

func twoCorpora(t *testing.T) (srcs []Source, base string) {
	base = t.TempDir()
	p, n := filepath.Join(base, "p"), filepath.Join(base, "n")
	put(t, p, "a", marker+"-shared") // in both, under different names
	put(t, n, "zz", marker+"-shared")
	put(t, p, "b", marker+"-only-pinned")
	put(t, n, "c", marker+"-only-newer")
	put(t, n, "big", strings.Repeat("x", 100))
	return []Source{{"pinned", p}, {"newer", n}}, base
}

// Inputs of both versions are pooled; the same content under two names is one input.
func TestCollectPoolsBothVersionsAndDeduplicatesByContent(t *testing.T) {
	srcs, _ := twoCorpora(t)
	c, err := Collect(srcs, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Cands) != 3 || c.Duplicates != 1 || c.Skipped != 1 {
		t.Fatalf("cands %d dup %d skipped %d, want 3 1 1", len(c.Cands), c.Duplicates, c.Skipped)
	}
	var both int
	for _, x := range c.Cands {
		if len(x.From) == 2 {
			both++
		}
	}
	if both != 1 {
		t.Errorf("%d input(s) from both corpora, want 1", both)
	}
}

func TestCollectSkipsSymlinksAndMissingDirIsError(t *testing.T) {
	base := t.TempDir()
	d := filepath.Join(base, "d")
	put(t, d, "real", "x")
	if err := os.Symlink(filepath.Join(d, "real"), filepath.Join(d, "link")); err != nil {
		t.Skip("no symlinks")
	}
	c, err := Collect([]Source{{"pinned", d}}, 0)
	if err != nil || len(c.Cands) != 1 || c.Skipped != 1 {
		t.Fatalf("%v cands %d skipped %d, want one input and the link skipped", err, len(c.Cands), c.Skipped)
	}
	if _, err := Collect([]Source{{"pinned", filepath.Join(base, "none")}}, 0); err == nil {
		t.Error("a missing corpus directory must be an error")
	}
}

// Only inputs that reach changed code in at least one build are kept; an input
// with no profile in a build counts as reaching nothing there.
func TestDecideKeepsOnlyInputsThatReachChangedCode(t *testing.T) {
	srcs, _ := twoCorpora(t)
	c, _ := Collect(srcs, 50)
	d := map[string]string{} // content tail -> digest
	for _, x := range c.Cands {
		b, _ := os.ReadFile(x.path)
		d[string(b)[len(marker):]] = x.Digest
	}
	rep := Decide(c, []ReachSet{
		{Label: "pinned", Reach: map[string][]string{d["-only-pinned"]: {"f.go F"}}},
		{Label: "newer", Reach: map[string][]string{d["-only-newer"]: {"f.go G"}, d["-only-pinned"]: {"f.go F"}}, Unmeasured: []string{d["-shared"]}},
	})
	if len(rep.Kept) != 2 || rep.Dropped != 1 || rep.Unmeasured != 1 {
		t.Fatalf("kept %d dropped %d unmeasured %d, want 2 1 1: %+v", len(rep.Kept), rep.Dropped, rep.Unmeasured, rep)
	}
	for _, k := range rep.Kept {
		if k.Digest == d["-only-pinned"] && strings.Join(k.ReachIn, "+") != "newer+pinned" {
			t.Errorf("reached_in = %v, want both builds", k.ReachIn)
		}
		if k.Digest == d["-shared"] {
			t.Error("an input that reaches nothing was kept")
		}
	}
}

// No input bytes in the report, and the kept corpus holds exactly the kept inputs by digest.
func TestFeedReportHasNoInputBytesAndWriteKeptIsDigestNamed(t *testing.T) {
	srcs, base := twoCorpora(t)
	c, _ := Collect(srcs, 50)
	reach := map[string][]string{}
	for _, x := range c.Cands {
		reach[x.Digest] = []string{"f.go F"}
	}
	rep := Decide(c, []ReachSet{{Label: "pinned", Reach: reach}})
	b, _ := json.Marshal(rep)
	if strings.Contains(string(b), marker) {
		t.Fatalf("report carries input bytes: %s", b)
	}
	out := filepath.Join(base, "out")
	if err := WriteKept(out, srcs, c, rep); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(out)
	if len(es) != len(rep.Kept) {
		t.Fatalf("%d files written, want %d", len(es), len(rep.Kept))
	}
	for _, e := range es {
		if len(e.Name()) != 12 {
			t.Errorf("file %q is not named by a 12-digit digest", e.Name())
		}
	}
	// never into a non-empty directory, never over a source
	if err := WriteKept(out, srcs, c, rep); err == nil {
		t.Error("a non-empty output directory must be refused")
	}
	stray := filepath.Join(base, "stray")
	put(t, stray, "other-file", "x")
	if err := WriteKept(stray, srcs, c, rep); err == nil {
		t.Error("an output directory with other files in it must be refused")
	}
	if err := WriteKept(srcs[0].Dir, srcs, c, rep); err == nil {
		t.Error("a source directory as output must be refused")
	}
}
