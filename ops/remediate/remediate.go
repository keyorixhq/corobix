package main

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Options of one run. makeCopy and checkScope are seams for the red proofs in the
// tests (a copy that is the original; a scope rule that lets everything through);
// the command line never sets them.
type Options struct {
	Module, Pkg, Fuzz, Repro string
	Out                      string
	Model                    *Model
	Attempts, MaxLines       int
	MaxMessage               int
	StepTimeout              time.Duration

	makeCopy   func(src, dst string) error
	checkScope func([]FilePatch, string) error
}

type AttemptRecord struct {
	Attempt    int         `json:"attempt"`
	PromptSHA  string      `json:"prompt_sha256"`
	ReplySHA   string      `json:"reply_sha256,omitempty"`
	PatchSHA   string      `json:"patch_sha256,omitempty"`
	Changed    int         `json:"changed_lines,omitempty"`
	Model      ModelRecord `json:"model"`
	TokensIn   int         `json:"tokens_in"` // -1 = unknown
	TokensOut  int         `json:"tokens_out"`
	ModelWall  int64       `json:"model_wall_ms"`
	Outcome    string      `json:"outcome"`
	Reason     string      `json:"reason,omitempty"`
	Suspicious []string    `json:"suspicious,omitempty"`
	Stages     []Stage     `json:"stages,omitempty"`
}

type ModelRecord struct {
	Model
	CmdSHA string `json:"cmd_sha256"`
}

type Report struct {
	Outcome   string          `json:"outcome"`
	Verdict   string          `json:"verdict"`
	Fuzz      string          `json:"fuzz"`
	Pkg       string          `json:"pkg"`
	Repro     string          `json:"reproducer_name"`
	ReproSHA  string          `json:"reproducer_sha256"`
	Replays   []string        `json:"pristine_replays"`
	FailSHA   string          `json:"failure_message_sha256,omitempty"`
	Attempts  []AttemptRecord `json:"attempts"`
	FinalPach string          `json:"final_patch_sha256,omitempty"`
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Run is the whole procedure. It writes report.json, audit/ and (only for a
// verified fix) final.patch into the new directory o.Out.
func Run(o Options) (*Report, error) {
	if o.makeCopy == nil {
		o.makeCopy = copyTree
	}
	if o.checkScope == nil {
		o.checkScope = CheckScope
	}
	mod, err := filepath.Abs(o.Module)
	if err != nil {
		return nil, err
	}
	if !filepath.IsLocal(strings.TrimPrefix(o.Pkg, "./")) && o.Pkg != "." {
		return nil, fmt.Errorf("--pkg must be a path inside the module")
	}
	pkgDir := filepath.Join(mod, filepath.FromSlash(o.Pkg))
	if !safeName.MatchString(o.Repro) || !safeName.MatchString(o.Fuzz) || !strings.HasPrefix(o.Fuzz, "Fuzz") {
		return nil, fmt.Errorf("bad --fuzz or --reproducer name")
	}
	corpus := filepath.Join(pkgDir, "testdata", "fuzz", o.Fuzz)
	st, err := os.Lstat(filepath.Join(corpus, o.Repro))
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("reproducer %s is not a regular file in the harness corpus", o.Repro)
	}
	raw, _ := os.ReadFile(filepath.Join(corpus, o.Repro))
	repro, err := ReadCorpusValues(filepath.Join(corpus, o.Repro))
	if err != nil {
		return nil, err
	}
	ents, _ := os.ReadDir(corpus)
	h := Harness{Pkg: o.Pkg, Fuzz: o.Fuzz, Repro: o.Repro}
	for _, e := range ents {
		if e.Type().IsRegular() {
			h.Corpus++
		}
	}
	harnessFile := findHarnessFile(mod, pkgDir, o.Fuzz)
	if harnessFile == "" {
		return nil, fmt.Errorf("%s is not defined in a _test.go file of %s", o.Fuzz, o.Pkg)
	}
	if err := os.Mkdir(o.Out, 0o755); err != nil {
		return nil, fmt.Errorf("--out must be a new directory: %v", err)
	}
	work, err := os.MkdirTemp("", "remediate-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	o.Model.HomeDir = filepath.Join(work, "home")
	os.Mkdir(o.Model.HomeDir, 0o755)

	rep := &Report{Fuzz: o.Fuzz, Pkg: o.Pkg, Repro: o.Repro, ReproSHA: sum(raw)}
	defer func() { writeReport(o.Out, rep) }()

	// Step 0: before any model, on a pristine copy.
	pristine := filepath.Join(work, "pristine")
	if err := o.makeCopy(mod, pristine); err != nil {
		return rep, err
	}
	var first RunResult
	for i := 0; i < 3; i++ {
		r := h.Replay(pristine, o.Model.HomeDir, o.StepTimeout)
		rep.Replays = append(rep.Replays, r.Kind)
		if i == 0 {
			first = r
		}
		if r.Kind != "fail" {
			break
		}
	}
	switch {
	case first.Kind != "fail" && first.Kind != "pass":
		return finish(rep, "error", "pristine replay did not run the reproducer: "+first.Kind), nil
	case first.Kind == "pass":
		return finish(rep, "not-reproduced", "reproducer passes on the pristine module: nothing to remediate"), nil
	case len(rep.Replays) < 3 || rep.Replays[2] != "fail" || rep.Replays[1] != "fail":
		return finish(rep, "flaky", "reproducer does not fail on every replay"), nil
	}
	fail := ExtractFailure(first.Out, pristine, repro, o.MaxMessage)
	rep.FailSHA = sum([]byte(fail.Message))

	prev := ""
	for n := 1; n <= o.Attempts; n++ {
		a := o.attempt(n, h, fail, prev, mod, work, harnessFile, repro, rep)
		rep.Attempts = append(rep.Attempts, a)
		if a.Outcome == "verified-fix" {
			return finish(rep, "verified-fix", ""), nil
		}
		prev = fmt.Sprintf("attempt %d: %s: %s", n, a.Outcome, a.Reason)
		if len(a.Suspicious) > 0 {
			prev += "; flagged: " + strings.Join(a.Suspicious, ", ")
		}
	}
	last := rep.Attempts[len(rep.Attempts)-1].Outcome
	for _, a := range rep.Attempts {
		if a.Outcome == "suspicious" {
			last = "suspicious"
		}
	}
	return finish(rep, last, ""), nil
}

func (o Options) attempt(n int, h Harness, fail Failure, prev, mod, work, harnessFile string, repro [][]byte, rep *Report) AttemptRecord {
	prompt := BuildPrompt(fail, prev, o.MaxLines, harnessFile)
	a := AttemptRecord{Attempt: n, PromptSHA: sum([]byte(prompt)), TokensIn: -1, TokensOut: -1,
		Model: ModelRecord{*o.Model, sum([]byte(o.Model.Cmd + "\x00" + strings.Join(o.Model.Args, "\x00")))}}
	dir := filepath.Join(o.Out, "audit", fmt.Sprintf("attempt-%d", n))
	os.MkdirAll(dir, 0o755)
	defer func() {
		b, _ := json.MarshalIndent(a, "", "  ")
		os.WriteFile(filepath.Join(dir, "record.json"), b, 0o644)
	}()
	os.WriteFile(filepath.Join(dir, "prompt.txt"), []byte(prompt), 0o644)
	reject := func(reason string) AttemptRecord { a.Outcome, a.Reason = "patch-rejected", reason; return a }

	c := o.Model.Run(prompt)
	a.ModelWall = c.Wall.Milliseconds()
	if c.HaveUsage {
		a.TokensIn, a.TokensOut = c.TokensIn, c.TokensOut
	}
	os.WriteFile(filepath.Join(dir, "reply.txt"), c.Reply, 0o644)
	a.ReplySHA = sum(c.Reply)
	if c.Err != nil {
		a.Outcome, a.Reason = "model-error", c.Err.Error()
		return a
	}
	r, err := ParseReply(c.Reply)
	if err != nil {
		return reject(err.Error())
	}
	a.PatchSHA = sum([]byte(r.Patch))
	os.WriteFile(filepath.Join(dir, "patch.diff"), []byte(r.Patch), 0o644)
	fps, err := ParsePatch(r.Patch)
	if err != nil {
		return reject(err.Error())
	}
	add, del := Changed(fps)
	a.Changed = add + del
	if a.Changed > o.MaxLines {
		return reject(fmt.Sprintf("patch changes %d lines, limit %d", a.Changed, o.MaxLines))
	}
	if err := o.checkScope(fps, harnessFile); err != nil {
		return reject(err.Error())
	}
	cp := filepath.Join(work, fmt.Sprintf("attempt-%d", n))
	defer os.RemoveAll(cp)
	if err := o.makeCopy(mod, cp); err != nil {
		a.Outcome, a.Reason = "error", err.Error()
		return a
	}
	if err := ApplyPatch(cp, fps); err != nil {
		a.Outcome, a.Reason = "patch-did-not-apply", err.Error()
		return a
	}
	a.Suspicious = Suspicion(fps, repro)
	a.Outcome, a.Reason, a.Stages = Verify(h, cp, o.Model.HomeDir, o.StepTimeout, repro)
	if a.Outcome == "verified-fix" && len(a.Suspicious) > 0 {
		a.Outcome, a.Reason = "suspicious", "verified, but flagged for a human: "+strings.Join(a.Suspicious, ", ")
	}
	if a.Outcome == "verified-fix" {
		rep.FinalPach = a.PatchSHA
		os.WriteFile(filepath.Join(o.Out, "final.patch"), []byte(r.Patch), 0o644)
	}
	return a
}

func finish(rep *Report, outcome, why string) *Report {
	rep.Outcome = outcome
	rep.Verdict = fmt.Sprintf("%s: %s/%s reproducer %s (sha256 %.12s)", outcome, rep.Pkg, rep.Fuzz, rep.Repro, rep.ReproSHA)
	if why != "" {
		rep.Verdict += ": " + why
	}
	if outcome == "verified-fix" {
		rep.Verdict += fmt.Sprintf(": patch sha256 %.12s, %d attempt(s)", rep.FinalPach, len(rep.Attempts))
	}
	return rep
}

func writeReport(out string, rep *Report) {
	b, _ := json.MarshalIndent(rep, "", "  ")
	os.WriteFile(filepath.Join(out, "report.json"), b, 0o644)
	os.WriteFile(filepath.Join(out, "verdict.txt"), []byte(rep.Verdict+"\n"), 0o644)
}

// findHarnessFile returns the module-relative file that declares func fuzz.
func findHarnessFile(mod, pkgDir, fuzz string) string {
	re := regexp.MustCompile(`(?m)^func ` + fuzz + `\(`)
	ents, _ := os.ReadDir(pkgDir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), "_test.go") {
			if b, err := os.ReadFile(filepath.Join(pkgDir, e.Name())); err == nil && re.Match(b) {
				rel, _ := filepath.Rel(mod, filepath.Join(pkgDir, e.Name()))
				return filepath.ToSlash(rel)
			}
		}
	}
	return ""
}

// copyTree copies regular files and directories; symlinks and .git are skipped.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		switch {
		case d.IsDir() && d.Name() == ".git":
			return filepath.SkipDir
		case d.IsDir():
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		case !d.Type().IsRegular():
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(filepath.Join(dst, rel), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}
