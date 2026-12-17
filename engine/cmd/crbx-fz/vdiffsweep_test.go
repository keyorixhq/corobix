package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/vdiffsweep"
)

// The sweep end to end on the invented fixture module: the real vdiff runs in
// process (the production runner starts a child process under a budget).
func inProcess(ctx context.Context, args []string) (int, []byte, error) {
	var so, se bytes.Buffer
	code := run(args, &so, &se)
	return code, so.Bytes(), nil
}

func TestVdiffSweepEndToEndOnTheFixture(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	base := t.TempDir()
	trees := filepath.Join(base, "trees")
	pinned := writeModule(t, filepath.Join(trees, "example.com", "vd@v1.0.0"), fixtureV1)
	writeModule(t, filepath.Join(trees, "example.com", "vd@v1.1.0"), fixtureV2)
	id := targetID(t, pinned, "Check")
	inputs := filepath.Join(base, "inputs")
	for name, body := range map[string]string{"p": "Pxx", "r": "Rxx", "c": "Cxx", "same": "zzzz"} {
		if err := os.MkdirAll(filepath.Join(inputs, "t-vd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(inputs, "t-vd", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan := fmt.Sprintf(`{"module":"x","rows":[{"target":"t-vd","library":"example.com/vd","pinned":"v1.0.0","newer":"v1.1.0","kept_inputs":"yes","input_files":4,"run_id":%q}],"skipped":[],"resolved":true,"lead":"x"}`, id)
	planFile := filepath.Join(base, "plan.json")
	os.WriteFile(planFile, []byte(plan), 0o644)
	outDir := filepath.Join(base, "out")

	var so, se bytes.Buffer
	code := vdiffsweep.Main([]string{"--plan", planFile, "--trees", trees, "--inputs", inputs, "--out", outDir, "--row-budget", "5m"}, &so, &se, inProcess)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, so.String(), se.String())
	}
	b, err := os.ReadFile(filepath.Join(outDir, "t-vd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec vdiffsweep.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != vdiffsweep.OutDifferences || rec.Differences != 3 || rec.Inputs != 4 ||
		rec.Classes["fixed-in-latest"] != 1 || rec.Classes["regression-in-latest"] != 1 || rec.Classes["behaviour-change"] != 1 || len(rec.Digests) != 3 {
		t.Errorf("record = %+v", rec)
	}
	if rec.Focus == nil || rec.Focus.Sampled != 4 {
		t.Errorf("focus features = %+v (the sweep asks for focus by default)", rec.Focus)
	}
	for _, in := range []string{"Pxx", "Rxx", "Cxx", `"p"`, `"same"`} {
		if strings.Contains(string(b), in) {
			t.Errorf("the record holds %q: an input or an input name", in)
		}
	}
}

// A targets.conf id (package|FuzzFunc) becomes the id discover shows, found by
// the real discovery in the pinned tree, and the id is the one vdiff accepts.
func TestVdiffPlanRunIDIsTheDiscoverID(t *testing.T) {
	base := t.TempDir()
	trees := filepath.Join(base, "trees")
	pinned := writeModule(t, filepath.Join(trees, "example.com", "vd@v1.0.0"), fixtureV1)
	writeModule(t, filepath.Join(trees, "example.com", "vd@v1.1.0"), fixtureV2)
	mod := filepath.Join(base, "app")
	os.MkdirAll(mod, 0o755)
	os.WriteFile(filepath.Join(mod, "go.mod"), []byte("module example.com/app\n\ngo 1.21\n\nrequire example.com/vd v1.0.0\n"), 0o644)
	conf := filepath.Join(base, "targets.conf")
	os.WriteFile(conf, []byte("example.com/vd|FuzzCheck|30s\nexample.com/vd|FuzzNoSuchThing|30s\n"), 0o644)

	var so, se bytes.Buffer
	code := run([]string{"vdiff-plan", "--conf", conf, "--module", mod, "--newer", "--trees", trees, "--json"}, &so, &se)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, se.String())
	}
	var p struct {
		Rows []struct {
			Target string
			RunID  string `json:"run_id"`
		} `json:"rows"`
		Skipped []struct{ Target, Reason string } `json:"skipped"`
	}
	if err := json.Unmarshal(so.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	want := targetID(t, pinned, "Check")
	if len(p.Rows) != 1 || p.Rows[0].RunID != want || p.Rows[0].Target != "example.com-vd__FuzzCheck" {
		t.Fatalf("rows = %+v, want one row with run id %q", p.Rows, want)
	}
	if len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0].Reason, "no discover target") {
		t.Errorf("skipped = %+v: a fuzz function with no matching function is not runnable", p.Skipped)
	}
}
