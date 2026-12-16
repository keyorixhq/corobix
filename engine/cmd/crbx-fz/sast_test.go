package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/finding"
	runpkg "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

// snapshot is every file under dirs: path, mode, size and content.
func snapshot(t *testing.T, dirs ...string) string {
	t.Helper()
	var b strings.Builder
	for _, d := range dirs {
		filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, _ := e.Info()
			b.WriteString(p + " " + info.Mode().String() + " ")
			if !e.IsDir() {
				c, _ := os.ReadFile(p)
				b.Write(c)
			}
			b.WriteString("\n")
			return nil
		})
	}
	return b.String()
}

// sastFixture builds a module, a defects dir and a SARIF file in one temp dir.
func sastFixture(t *testing.T) (work, mod, defects, sarif string) {
	t.Helper()
	work = t.TempDir()
	mod = filepath.Join(work, "mod")
	defects = filepath.Join(work, "defects")
	os.MkdirAll(filepath.Join(mod, "lib"), 0o755)
	os.MkdirAll(filepath.Join(defects, "patches"), 0o755)
	os.WriteFile(filepath.Join(mod, "lib", "tiny.go"), []byte("package lib\n"), 0o644)
	os.WriteFile(filepath.Join(defects, "patches", "P01.patch"),
		[]byte("--- a/lib/tiny.go\n+++ b/lib/tiny.go\n@@ -1,2 +1,2 @@\n package lib\n-a\n+b\n"), 0o644)
	os.WriteFile(filepath.Join(defects, "patches", "P02.patch"),
		[]byte("--- a/lib/tiny.go\n+++ b/lib/tiny.go\n@@ -50,2 +50,2 @@\n x\n-a\n+b\n"), 0o644)
	sarif = filepath.Join(work, "in.sarif")
	os.WriteFile(sarif, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec"}},"results":[
{"ruleId":"G104","level":"warning","message":{"text":"unhandled"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file://`+mod+`/lib/tiny.go"},"region":{"startLine":"2"}}}]}]}]}`), 0o644)
	return
}

func runSast(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := run(append([]string{"sast"}, args...), &o, &e)
	return code, o.String(), e.String()
}

func TestSastIngestAndCompareAreReadOnly(t *testing.T) {
	work, mod, defects, sarif := sastFixture(t)
	before := snapshot(t, work)

	code, out, errs := runSast("ingest", "--sarif", sarif, "--module", mod)
	if code != 0 || !strings.Contains(out, "sast: 1 findings") || !strings.Contains(out, "G104") {
		t.Fatalf("ingest %d %q %q", code, out, errs)
	}
	code, out, errs = runSast("ingest", "--sarif", sarif, "--module", mod, "--json")
	var j struct {
		Findings int
		Counts   []struct{ Rule string }
	}
	if code != 0 || json.Unmarshal([]byte(out), &j) != nil || j.Findings != 1 || j.Counts[0].Rule != "G104" {
		t.Fatalf("ingest --json %d %q %q", code, out, errs)
	}
	code, out, errs = runSast("compare", "--sarif", sarif, "--defects", defects, "--module", mod)
	if code != 0 || !strings.Contains(out, "P01          SEEN") || !strings.Contains(out, "P02          NOT-SEEN") || !strings.Contains(out, "seen 1 of 2\n") {
		t.Fatalf("compare %d %q %q", code, out, errs)
	}
	code, out, _ = runSast("compare", "--sarif", sarif, "--defects", defects, "--module", mod, "--json", "--window", "3")
	if code != 0 || !strings.Contains(out, `"summary": "seen 1 of 2"`) {
		t.Fatalf("compare --json %d %q", code, out)
	}
	if after := snapshot(t, work); after != before {
		t.Fatalf("ingest or compare changed files:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestSastCandidatesFileIsTheOnlyWrite(t *testing.T) {
	work, mod, _, sarif := sastFixture(t)
	cand := filepath.Join(work, "cand.json")
	before := snapshot(t, work)
	if code, _, e := runSast("ingest", "--sarif", sarif, "--module", mod, "--candidates", cand); code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	var cs []map[string]any
	b, _ := os.ReadFile(cand)
	if json.Unmarshal(b, &cs) != nil || len(cs) != 1 || cs[0]["source"] != "sast" || cs[0]["class"] != "unclassified" {
		t.Fatalf("candidates: %s", b)
	}
	os.Remove(cand)
	if after := snapshot(t, work); after != before {
		t.Fatal("something besides --candidates was written")
	}
	// An existing file is not overwritten.
	os.WriteFile(cand, []byte("keep"), 0o644)
	if code, _, _ := runSast("ingest", "--sarif", sarif, "--module", mod, "--candidates", cand); code != 2 {
		t.Fatalf("overwrite exit %d", code)
	}
	if b, _ := os.ReadFile(cand); string(b) != "keep" {
		t.Fatal("existing candidates file was overwritten")
	}
}

func TestSastUsageAndErrors(t *testing.T) {
	_, mod, defects, sarif := sastFixture(t)
	for _, a := range [][]string{
		{}, {"bogus"}, {"ingest"}, {"ingest", "--sarif", sarif}, {"compare", "--sarif", sarif},
		{"compare", "--sarif", sarif, "--defects", defects, "--window", "-1"},
		{"ingest", "--sarif", sarif, "--module", mod, "--tool", "gosec"}, // --tool without --run
		{"ingest", "--sarif", filepath.Join(t.TempDir(), "none"), "--module", mod},
		{"compare", "--sarif", sarif, "--defects", defects}, // absolute location, no --module
	} {
		if code, _, _ := runSast(a...); code != 2 {
			t.Errorf("%v: exit %d", a, code)
		}
	}
}

func TestSastRunIsOptIn(t *testing.T) {
	d := t.TempDir()
	marker := filepath.Join(d, "ran")
	os.WriteFile(filepath.Join(d, "gosec"), []byte("#!/bin/sh\ntouch "+marker+"\necho '{}'\n"), 0o755)
	t.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
	_, mod, _, sarif := sastFixture(t)
	if code, _, _ := runSast("ingest", "--sarif", sarif, "--module", mod); code != 0 {
		t.Fatal("ingest failed")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("scanner ran without --run")
	}
	out := filepath.Join(t.TempDir(), "new.sarif")
	code, _, e := runSast("ingest", "--sarif", out, "--module", mod, "--run", "--tool", "gosec")
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("scanner did not run with --run: %d %s", code, e)
	}
	if code != 2 { // the fake scanner's "{}" is not SARIF: refused, not guessed
		t.Fatalf("exit %d", code)
	}
}

func runImport(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := run(append([]string{"sast-import"}, args...), &o, &e)
	return code, o.String(), e.String()
}

func TestSastImportPrintsCandidatesAndWritesNothing(t *testing.T) {
	work, mod, _, sarif := sastFixture(t)
	os.WriteFile(filepath.Join(mod, "lib", "tiny.go"), []byte("package lib\n\nfunc F() {\n}\n"), 0o644)
	// the same result twice, and a fuzz finding at the same place
	two := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec"}},"results":[` + strings.Repeat(
		`{"ruleId":"G104","level":"warning","message":{"text":"SECRET-MESSAGE"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"lib/tiny.go"},"region":{"startLine":3}}}]},`, 1) +
		`{"ruleId":"G104","level":"warning","message":{"text":"SECRET-MESSAGE"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"lib/tiny.go"},"region":{"startLine":3}}}]}]}]}`
	os.WriteFile(sarif, []byte(two), 0o644)
	fdir := filepath.Join(work, "findings")
	os.MkdirAll(fdir, 0o755)
	before := snapshot(t, work)
	code, out, errs := runImport("--module", mod, sarif)
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	for _, w := range []string{"1 candidates (1 repeated results dropped, 0 at", "sast:gosec:G104 warning lib/tiny.go:3-3 func=F"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in %q", w, out)
		}
	}
	if strings.Contains(out, "SECRET-MESSAGE") || strings.Contains(out, mod) {
		t.Errorf("message or path leaked: %q", out)
	}
	if code, out, _ := runImport("--json", "--module", mod, sarif); code != 0 || !json.Valid([]byte(out)) || strings.Contains(out, "SECRET-MESSAGE") {
		t.Errorf("json: %d %q", code, out)
	}
	if snapshot(t, work) != before {
		t.Error("sast-import wrote something")
	}
}

func TestSastImportRefusals(t *testing.T) {
	work, mod, _, sarif := sastFixture(t)
	if c, _, _ := runImport(); c != 2 {
		t.Errorf("no file: %d", c)
	}
	if c, _, _ := runImport("--json", "--tsv", sarif); c != 2 {
		t.Errorf("json+tsv: %d", c)
	}
	bad := filepath.Join(work, "bad.sarif")
	os.WriteFile(bad, []byte(`{"version":"1.0"}`), 0o644)
	if c, _, e := runImport("--module", mod, bad); c != 2 || !strings.Contains(e, "2.1.0") {
		t.Errorf("bad: %d %q", c, e)
	}
	// a broken finding record is an error, not a silent skip
	fdir := filepath.Join(work, "findings")
	os.MkdirAll(fdir, 0o755)
	os.WriteFile(filepath.Join(fdir, "x.json"), []byte(`{}`), 0o644)
	if c, _, _ := runImport("--module", mod, "--findings", fdir, sarif); c != 2 {
		t.Errorf("broken record: %d", c)
	}
}

// A candidate at the place of a stored fuzz finding is flagged, not dropped.
func TestSastImportFlagsFuzzDuplicate(t *testing.T) {
	work, mod, _, sarif := sastFixture(t)
	os.WriteFile(filepath.Join(mod, "lib", "tiny.go"), []byte("package lib\n\nfunc F() {\n}\n\nfunc G() {\n}\n"), 0o644)
	os.WriteFile(sarif, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gosec"}},"results":[
{"ruleId":"G1","level":"warning","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"lib/tiny.go"},"region":{"startLine":3}}}]},
{"ruleId":"G2","level":"warning","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"lib/tiny.go"},"region":{"startLine":6}}}]}]}]}`), 0o644)
	rec := finding.New(runpkg.Finding{
		Target: target.Target{ID: "lib.F", PkgName: "lib", Name: "F", File: filepath.Join(mod, "lib/tiny.go"), Line: 3},
		Class:  triage.ClassPanicOther, Signature: "sig-x",
		Rating: triage.Rating{Label: "DEFECT", Rule: "r", Confidence: "high"},
		Own:    []triage.Frame{{File: filepath.Join(mod, "lib/tiny.go"), Line: 4}},
	}, finding.Options{Module: "example.com/m", Version: "v0", Root: mod, Now: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)})
	fdir := filepath.Join(work, "findings")
	os.MkdirAll(fdir, 0o755)
	if err := finding.WriteFile(filepath.Join(fdir, "a.json"), rec); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runImport("--module", mod, "--findings", fdir, sarif)
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	if !strings.Contains(out, "2 candidates (0 repeated results dropped, 1 at") ||
		!strings.Contains(out, "sast:gosec:G1 warning lib/tiny.go:3-3 func=F duplicate_of_fuzz") ||
		strings.Contains(out, "func=G duplicate_of_fuzz") {
		t.Errorf("%s", out)
	}
}
