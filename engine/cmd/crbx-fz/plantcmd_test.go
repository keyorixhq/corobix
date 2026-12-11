package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/plant"
	"github.com/keyorixhq/corobix/engine/telemetry"
)

func TestPlantRefusesWithoutIsolated(t *testing.T) {
	dir := t.TempDir()
	res := filepath.Join(dir, "res")
	var out, errb bytes.Buffer
	rc := run([]string{"plant", "--lib", dir, "--defects", dir, "--harness", dir, "--out", res}, &out, &errb)
	if rc != 2 {
		t.Fatalf("rc %d, want 2", rc)
	}
	for _, want := range []string{"refusing to run without --isolated", "isolated zone", "no secrets, no network"} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, errb.String())
		}
	}
	if _, err := os.Stat(res); err == nil {
		t.Error("the result directory was created")
	}
}

func TestPlantUsageAndLogWarning(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run([]string{"plant", "--isolated"}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "usage: crbx-fz plant") {
		t.Fatalf("no flags: rc %d %s", rc, errb.String())
	}
	errb.Reset()
	dir := t.TempDir()
	rc := run([]string{"plant", "--lib", dir, "--defects", dir, "--harness", dir, "--out", filepath.Join(dir, "r"), "--isolated"}, &out, &errb)
	if rc != 2 || !strings.Contains(errb.String(), "may contain crash inputs") {
		t.Fatalf("empty dirs: rc %d %s", rc, errb.String())
	}
}

func TestPlantSummary(t *testing.T) {
	rep := plant.Report{Gen: "g", Lib: "l", ControlResult: plant.ControlOK, Results: []plant.Result{
		{Defect: plant.Defect{ID: "P1"}, Outcome: plant.KilledBySeeds},
		{Defect: plant.Defect{ID: "P2"}, Outcome: plant.KilledByFuzz},
		{Defect: plant.Defect{ID: "P3"}, Outcome: plant.Survived},
		{Defect: plant.Defect{ID: "P4"}, Outcome: plant.HarnessError, Detail: "patch does not apply"},
	}}
	var out bytes.Buffer
	printPlant(&out, rep, time.Minute, "res")
	want := "plant: killed 2/3 (gen g, lib l); invalid, not counted: P4 (harness-error: patch does not apply)\n"
	if !strings.HasPrefix(out.String(), want) {
		t.Errorf("summary:\n%s\nwant first line\n%s", out.String(), want)
	}
}

// The whole command, seeds only: exit 0 with a passing control, 1 with a failing one.
func TestPlantExitCodes(t *testing.T) {
	for name, c := range map[string]struct {
		body    string
		rc      int
		summary string
		control string
	}{
		"control passes": {`if tiny.One() != 1 { t.Fatal("wrong") }`, 0, "plant: killed 1/1 (gen h, lib tiny), seeds only\n", "control-ok"},
		"control fails":  {`t.Fatal("always")`, 1, "plant: killed 0/0 (gen h, lib tiny), seeds only; invalid, not counted: D1 (control-FAIL(killed-by-seeds))\n", "control-FAIL:killed-by-seeds"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for path, text := range map[string]string{
				"tiny/go.mod":               "module example.com/tiny\n\ngo 1.22\n",
				"tiny/tiny.go":              "package tiny\n\nfunc One() int { return 1 }\n",
				"d/defects.tsv":             "id\ttarget\tlib\tdifficulty\nD1\ttiny.One\ttiny\teasy\n",
				"d/patches/D1.patch":        "--- a/tiny.go\n+++ b/tiny.go\n@@ -1,3 +1,3 @@\n package tiny\n \n-func One() int { return 1 }\n+func One() int { return 2 }\n",
				"h/aiharness_one/o_test.go": "package o\n\nimport (\n\t\"testing\"\n\n\t\"example.com/tiny\"\n)\n\nvar _ = tiny.One\n\nfunc TestOne(t *testing.T) { " + c.body + " }\n\nfunc FuzzOne(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) {}) }\n",
			} {
				p := filepath.Join(dir, path)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var out, errb bytes.Buffer
			rc := run([]string{"plant", "--lib", filepath.Join(dir, "tiny"), "--defects", filepath.Join(dir, "d"),
				"--harness", filepath.Join(dir, "h"), "--out", filepath.Join(dir, "res"), "--fuzztime", "0", "--isolated",
				"--telemetry", filepath.Join(dir, "tel")}, &out, &errb)
			if rc != c.rc || !strings.Contains(out.String(), c.summary) {
				t.Errorf("rc %d (want %d)\nstdout:\n%s\nstderr:\n%s", rc, c.rc, out.String(), errb.String())
			}
			tel := filepath.Join(dir, "tel")
			if err := telemetry.Validate(tel); err != nil {
				t.Fatal(err)
			}
			files := allFiles(t, tel)
			for _, w := range []string{`{"kind":"plant-control","id":"h/tiny","outcome":"` + c.control + `",`,
				`{"kind":"plant-defect","id":"D1","outcome":"killed-by-seeds",`,
				`"phase":"plant-defect","event":"start","id":"D1"`, `"phase":"plant-defect","event":"end","id":"D1"`} {
				if !strings.Contains(files, w) {
					t.Errorf("telemetry lacks %s:\n%s", w, files)
				}
			}
		})
	}
}
