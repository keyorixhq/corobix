package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Stages runs the existing crbx-fz verbs, as subprocesses, on throwaway copies
// of the module. Nothing here runs in the tool's process; generated code runs
// only inside those subprocesses and only when Isolated is set.
type Stages struct {
	Crbx         string // path of crbx-fz
	Isolated     bool
	StageTimeout time.Duration
	HealthTime   time.Duration
	HealthMax    int
	PlantTime    time.Duration
	EnvPassthru  []string
	scrub        string // work directory, replaced in kept text
}

// stageEnv is the allow-list for every stage: no network by proxy, no secrets.
func (s *Stages) stageEnv() []string {
	extra := append([]string{"GOCACHE", "GOMODCACHE", "GOMAXPROCS", "GOTOOLCHAIN", "GOFLAGS"}, s.EnvPassthru...)
	return append(baseEnv(extra), "GOPROXY=off")
}

// runCmd runs a command in its own process group with a timeout and an output
// cap, and returns the combined output and the exit code (-1 = did not run or
// was killed).
func (s *Stages) runCmd(dir string, args ...string) (string, int, error) {
	_, both, code, err := s.runSplit(dir, args...)
	return both, code, err
}

// runSplit is runCmd with stdout apart from the combined output (the JSON of a
// verb is on stdout, its progress on stderr).
func (s *Stages) runSplit(dir string, args ...string) (stdout, both string, code int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.StageTimeout)
	defer cancel()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Env = append(s.stageEnv(), "PWD="+dir)
	out := &capBuffer{max: 8 << 20}
	so := &capBuffer{max: 8 << 20}
	cmd.Stdout, cmd.Stderr = io.MultiWriter(out, so), out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return "", "", -1, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		code = 0
		if err != nil {
			code = -1
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			}
		}
		return so.b.String(), out.b.String(), code, nil
	case <-ctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		return so.b.String(), out.b.String(), -1, fmt.Errorf("timed out after %s", s.StageTimeout)
	}
}

// copyTree copies the module into dst: regular files and directories only (no
// symlinks), without .git.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		target := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o755)
		case d.Type().IsRegular():
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			defer in.Close()
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, in); err != nil {
				out.Close()
				return err
			}
			return out.Close()
		}
		return nil
	})
}

// StageRecord is the audit form of a stage: a verdict, a hash of the log and, for
// the compile step only, the first lines of the compiler error. Logs of the
// other stages can hold crash inputs and are never stored.
type StageRecord struct {
	Name    string `json:"name"`
	Verdict string `json:"verdict"`
	LogSHA  string `json:"log_sha256,omitempty"`
	Head    string `json:"head,omitempty"`
	Detail  string `json:"detail,omitempty"` // fixed vocabulary only: class names, counts
}

func (s *Stages) record(name, verdict, log, detail string) StageRecord {
	r := StageRecord{Name: name, Verdict: verdict, Detail: detail}
	if log != "" {
		r.LogSHA = sha([]byte(log))
	}
	return r
}

// Attempt runs the stages for one extracted file in a fresh work directory under
// work and fills the outcome.
func (s *Stages) Attempt(root, work, id, file string, defect string, o *Outcome) []StageRecord {
	var recs []StageRecord
	mod := filepath.Join(work, "mod")
	if err := copyTree(root, mod); err != nil {
		o.Built = Fail
		return append(recs, s.record("copy", "error", "", "copy of the module failed"))
	}
	hdir := filepath.Join(mod, "aiharness")
	if err := os.MkdirAll(hdir, 0o755); err != nil || os.WriteFile(filepath.Join(hdir, "harness_test.go"), []byte(file), 0o644) != nil {
		o.Built = Fail
		return append(recs, s.record("copy", "error", "", "writing the file failed"))
	}
	// Compile only: go test -c builds the test binary and does not start it, so
	// no init or TestMain of the generated file runs.
	out, code, err := s.runCmd(mod, "go", "test", "-c", "-o", os.DevNull, "./aiharness")
	c := s.record("compile", "pass", out, "")
	if err != nil || code != 0 {
		o.Built = Fail
		c.Verdict = "fail"
		c.Head = FirstLines(strings.ReplaceAll(out, work, "$WORK"), maxFeedbackLines)
		return append(recs, c)
	}
	o.Built = Pass
	recs = append(recs, c)
	if !s.Isolated {
		o.CompileOnly = true
		return recs
	}
	// validate: the seeds run clean (crbx-fz check --seeds).
	out, _, _, err = s.runSplit(mod, s.Crbx, "check", "--seeds", "--json", hdir)
	var chk struct {
		Targets      int `json:"targets"`
		SeedFailures []struct {
			Cause string `json:"cause"`
		} `json:"seed_failures"`
	}
	v := s.record("validate", "pass", out, "")
	switch {
	case err != nil || json.Unmarshal([]byte(out), &chk) != nil:
		v.Verdict, o.ValidateWhy = "error", "check did not produce a report"
	case chk.Targets == 0:
		v.Verdict, o.ValidateWhy = "fail", "no fuzz target in the file"
	case len(chk.SeedFailures) > 0:
		v.Verdict, o.ValidateWhy = "fail", "a seed fails (cause "+chk.SeedFailures[0].Cause+")"
		v.Detail = o.ValidateWhy
	}
	if v.Verdict != "pass" {
		o.Validated = Fail
		v.Detail = o.ValidateWhy
		return append(recs, v)
	}
	o.Validated = Pass
	recs = append(recs, v)
	// quick and the planted defect: crbx-fz plant runs the harness on the clean
	// library (control) and on a copy with the defect patch.
	recs = append(recs, s.plant(root, work, id, defect, file, o)...)
	if o.ControlRun != Pass {
		return recs
	}
	// health: the kill rate of the harness against changed copies of the function.
	out, _, code, err = s.runSplit(mod, s.Crbx, "health", "--target", id, "--harness", "aiharness", "--json",
		"--time", s.HealthTime.String(), "--max", strconv.Itoa(s.HealthMax), mod)
	h := s.record("health", "pass", out, "")
	var rep struct {
		Control string `json:"control"`
		Mutants int    `json:"mutants"`
		Killed  int    `json:"killed"`
	}
	switch {
	case err != nil || json.Unmarshal([]byte(out), &rep) != nil:
		h.Verdict, o.HealthWhy = "error", "health did not produce a report"
	case rep.Control != "" && rep.Control != "ok" && rep.Control != "skipped":
		h.Verdict, o.HealthWhy = "fail", "control failed"
	default:
		o.Health = Pass
		if rep.Mutants > 0 {
			o.KillKnown, o.KillRate = true, float64(rep.Killed)/float64(rep.Mutants)
		}
		h.Detail = fmt.Sprintf("killed %d of %d", rep.Killed, rep.Mutants)
	}
	if o.Health != Pass {
		o.Health = Fail
	}
	return append(recs, h)
}

// plant runs `crbx-fz plant` on a clean copy with the harness and one defect.
// The control row is the quick criterion, the defect row the planted criterion.
func (s *Stages) plant(root, work, id, defect, file string, o *Outcome) []StageRecord {
	clean := filepath.Join(work, "clean")
	hd := filepath.Join(work, "h", "aiharness1")
	dd := filepath.Join(work, "defects")
	fail := func(why string) []StageRecord {
		o.ControlRun = Fail
		return []StageRecord{s.record("quick", "error", "", why)}
	}
	if copyTree(root, clean) != nil || os.MkdirAll(hd, 0o755) != nil || os.MkdirAll(filepath.Join(dd, "patches"), 0o755) != nil ||
		os.WriteFile(filepath.Join(hd, "harness_test.go"), []byte(file), 0o644) != nil {
		return fail("could not prepare the plant directories")
	}
	lib := filepath.Base(clean)
	tsv := "id\ttarget\tlib\tdifficulty\n"
	if defect != "" {
		p, err := os.ReadFile(defect)
		if err != nil || os.WriteFile(filepath.Join(dd, "patches", "planted.patch"), p, 0o644) != nil {
			return fail("could not read the defect patch")
		}
		tsv += "planted\t" + id + "\t" + lib + "\tplan\n"
	}
	if os.WriteFile(filepath.Join(dd, "defects.tsv"), []byte(tsv), 0o644) != nil {
		return fail("could not write defects.tsv")
	}
	po := filepath.Join(work, "plant-out")
	out, _, err := s.runCmd(work, s.Crbx, "plant", "--lib", clean, "--defects", dd, "--harness", filepath.Join(work, "h"),
		"--fuzztime", s.PlantTime.String(), "--out", po, "--name", lib, "--gen", "ai", "--isolated")
	q := s.record("quick", "pass", out, "")
	ctl := tsvOutcomes(filepath.Join(po, "controls.tsv"))
	if err != nil || len(ctl) != 1 {
		o.ControlRun = Fail
		q.Verdict, q.Detail = "error", "plant did not produce a control row"
		return []StageRecord{q}
	}
	if ctl[0] != "control-ok" {
		o.ControlRun = Fail
		q.Verdict, q.Detail = "fail", "control outcome "+ctl[0]
		return []StageRecord{q}
	}
	o.ControlRun = Pass
	recs := []StageRecord{q}
	res := tsvOutcomes(filepath.Join(po, "results.tsv"))
	p := s.record("planted", "fail", "", "")
	switch {
	case defect == "":
		p.Verdict, p.Detail = "error", "the plan row has no defect patch"
	case len(res) != 1:
		p.Verdict, p.Detail = "error", "no result row for the defect"
	case res[0] == "killed-by-seeds" || res[0] == "killed-by-fuzz":
		p.Verdict, p.Detail = "pass", res[0]
		o.Planted = Pass
	default:
		p.Detail = res[0] // survived or harness-error: fixed words of plant
	}
	if o.Planted != Pass {
		o.Planted = Fail
	}
	return append(recs, p)
}

// tsvOutcomes reads the `outcome` column of a plant TSV and nothing else (the
// detail column and the logs can carry text of the run).
func tsvOutcomes(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	cols, rows, err := readTSV(b)
	if err != nil {
		return nil
	}
	ix, err := colIndex(cols, "outcome")
	if err != nil {
		return nil
	}
	var out []string
	for _, r := range rows {
		out = append(out, r[ix["outcome"]])
	}
	return out
}
