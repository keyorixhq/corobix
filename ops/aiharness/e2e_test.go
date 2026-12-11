package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const goodHarness = `package aiharness

import (
	"bytes"
	"testing"

	"example.com/mini"
)

func FuzzParse(f *testing.F) {
	f.Add([]byte("banana"))
	f.Fuzz(func(t *testing.T, b []byte) {
		n, err := mini.Parse(b, mini.Limits{})
		if err != nil {
			return
		}
		if n != bytes.Count(b, []byte("a")) {
			t.Fatalf("count %d", n)
		}
	})
}
`

// A harness that builds and runs clean but checks nothing: the planted defect survives.
const weakHarness = `package aiharness

import (
	"testing"

	"example.com/mini"
)

func FuzzParse(f *testing.F) {
	f.Add([]byte("banana"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = mini.Parse(b, mini.Limits{})
	})
}
`

const brokenHarness = `package aiharness

import (
	"testing"

	"example.com/mini"
)

func FuzzParse(f *testing.F) { mini.Nope() }
`

var (
	crbxOnce sync.Once
	crbxPath string
	crbxErr  error
)

// realCrbx builds the engine's crbx-fz once (offline) for the end-to-end tests.
func realCrbx(t *testing.T) string {
	t.Helper()
	crbxOnce.Do(func() {
		dir, err := os.MkdirTemp("", "aih-crbx-")
		if err != nil {
			crbxErr = err
			return
		}
		crbxPath = filepath.Join(dir, "crbx-fz")
		c := exec.Command("go", "build", "-o", crbxPath, "./cmd/crbx-fz")
		c.Dir = "../../engine"
		c.Env = append(os.Environ(), "GOPROXY=off")
		if out, err := c.CombinedOutput(); err != nil {
			crbxErr = err
			t.Logf("%s", FirstLines(string(out), 10))
		}
	})
	if crbxErr != nil {
		t.Skip("cannot build crbx-fz offline: ", crbxErr)
	}
	return crbxPath
}

func writePlan(t *testing.T, rows ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "plan.tsv")
	abs, _ := filepath.Abs(mini)
	write(t, p, "# test plan\nlib\tid\trole\tdefect\tnote\n"+strings.ReplaceAll(strings.Join(rows, "\n"), "@MINI", abs)+"\n")
	return p
}

func newConfig(t *testing.T, plan string, model, crbx string, isolated bool) *Config {
	t.Helper()
	p, err := LoadPlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(mini)
	return &Config{Module: abs, Lib: "mini", Plan: p, Audit: filepath.Join(t.TempDir(), "r-audit"), WorkRoot: t.TempDir(), Attempts: 3, Threshold: 0.1,
		EngineCommit: "test",
		Model:        &Model{Cmd: model, Name: "fake", Version: "1", Temperature: "0", Timeout: 20e9, MaxOut: 1 << 20, PriceIn: -1, PriceOut: -1},
		Stages:       &Stages{Crbx: crbx, Isolated: isolated, StageTimeout: 240e9, HealthTime: 1e9, HealthMax: 6, PlantTime: 1e9}}
}

const planTargetRow = "mini\tmini.Parse\ttarget\t@MINI/defect.patch\t"

func readRecord(t *testing.T, dir string) AttemptRecord {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r AttemptRecord
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEndToEndRetryThenSuccess(t *testing.T) {
	crbx := realCrbx(t)
	plan := writePlan(t, planTargetRow)
	cmd, mdir := fakeModel(t, fence(brokenHarness), fence(goodHarness))
	c := newConfig(t, plan, cmd, crbx, true)
	res := c.RunFunction(c.Plan.Rows[0])
	if res.Verdict != VSuccess || res.Attempts != 2 {
		t.Fatalf("%+v", res)
	}
	if res.Builds != Pass || res.Valid != Pass || res.Planted != Pass || !res.KillKnown {
		t.Errorf("%+v", res)
	}
	if res.TokensIn != 2000 || res.TokensOut != 400 || res.CostKnown && res.CostSum != 0 {
		t.Errorf("usage not summed: %+v", res)
	}
	// the compiler error of attempt 1 is in the prompt of attempt 2, cut to 40 lines
	p2, _ := os.ReadFile(filepath.Join(mdir, "seen", "1.txt"))
	if !strings.Contains(string(p2), "does not compile") || !strings.Contains(string(p2), "undefined: mini.Nope") {
		t.Errorf("no compiler feedback in the second prompt (len %d):\n%s", len(p2), string(p2))
	}
	// both attempts are kept
	r1 := readRecord(t, AttemptDir(c.Audit, "mini", "mini.Parse", 1))
	r2 := readRecord(t, AttemptDir(c.Audit, "mini", "mini.Parse", 2))
	if r1.Verdict != VFailure || r2.Verdict != VSuccess || r1.PlanSHA != c.Plan.SHA || r2.PlanSHA != c.Plan.SHA || r1.PlanSHA == "" {
		t.Errorf("records: %+v %+v", r1, r2)
	}
	for _, f := range []string{"prompt.txt", "reply.txt", "harness_test.go", "record.json"} {
		if _, err := os.Stat(filepath.Join(AttemptDir(c.Audit, "mini", "mini.Parse", 2), f)); err != nil {
			t.Error(err)
		}
	}
	if r2.PromptSHA == "" || r2.ReplySHA == "" || r2.FileSHA == "" || r2.EngineCommit != "test" || r2.Model.Name != "fake" || r2.Model.CmdSHA == "" {
		t.Errorf("record fields: %+v", r2)
	}
	names := ""
	for _, s := range r2.Stages {
		names += s.Name + ":" + s.Verdict + " "
	}
	if names != "compile:pass validate:pass quick:pass planted:pass health:pass " {
		t.Errorf("stages: %s", names)
	}
}

func TestWithoutIsolatedOnlyTheCompileStepRuns(t *testing.T) {
	plan := writePlan(t, planTargetRow)
	cmd, _ := fakeModel(t, fence(goodHarness))
	// The crbx-fz path does not exist: if any stage past compile ran, it would fail.
	c := newConfig(t, plan, cmd, "/nonexistent/crbx-fz", false)
	res := c.RunFunction(c.Plan.Rows[0])
	if res.Verdict != VCompileOnly || res.Builds != Pass || res.Valid != Skip || res.Attempts != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestBuildsButFailsThePlantedDefect(t *testing.T) {
	crbx := realCrbx(t)
	plan := writePlan(t, planTargetRow)
	cmd, _ := fakeModel(t, fence(weakHarness))
	c := newConfig(t, plan, cmd, crbx, true)
	c.Attempts = 1
	res := c.RunFunction(c.Plan.Rows[0])
	if res.Verdict != VFailure || res.Builds != Pass || res.Valid != Pass || res.Planted != Fail || !strings.Contains(res.Reason, "planted defect not caught") {
		t.Fatalf("%+v", res)
	}
}

func TestControlIsNeverAccepted(t *testing.T) {
	crbx := realCrbx(t)
	plan := writePlan(t, "mini\tmini.Parse\tcontrol\t@MINI/defect.patch\t")
	cmd, _ := fakeModel(t, fence(goodHarness))
	c := newConfig(t, plan, cmd, crbx, true)
	res := c.RunFunction(c.Plan.Rows[0])
	if res.Verdict != VRejectedCtrl || !strings.HasPrefix(res.Reason, "ANOMALY") || res.Attempts != 1 {
		t.Fatalf("%+v", res)
	}
	var buf bytes.Buffer
	WriteReport(&buf, []FuncResult{res})
	if !strings.Contains(buf.String(), "control-anomalies=1") || strings.Contains(buf.String(), "success=1") {
		t.Errorf("report:\n%s", buf.String())
	}
}

func TestUnsafeReplyIsRejectedAndNotBuilt(t *testing.T) {
	plan := writePlan(t, planTargetRow)
	evil := strings.Replace(goodHarness, `"bytes"`, `"bytes"; "os/exec"`, 1)
	cmd, _ := fakeModel(t, fence(evil))
	c := newConfig(t, plan, cmd, "/nonexistent/crbx-fz", true)
	c.Attempts = 1
	res := c.RunFunction(c.Plan.Rows[0])
	if res.Verdict != VFailure || !strings.Contains(res.Reason, "imports os/exec") || res.Builds != Skip {
		t.Fatalf("%+v", res)
	}
	r := readRecord(t, AttemptDir(c.Audit, "mini", "mini.Parse", 1))
	if !strings.Contains(r.Rejected, "os/exec") || r.FileSHA != "" {
		t.Errorf("record: %+v", r)
	}
}
