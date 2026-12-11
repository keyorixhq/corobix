package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// goEnv is the environment of every go command that runs module code: allow-listed,
// no network, no key, no workspace file, no toolchain download.
func goEnv(home string) []string {
	e := []string{"HOME=" + home, "TMPDIR=" + home, "LANG=C.UTF-8", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off", "GOFLAGS=", "CGO_ENABLED=0"}
	for _, k := range []string{"PATH", "GOCACHE", "GOMODCACHE", "GOPATH", "GOROOT", "GOMAXPROCS"} {
		if v := os.Getenv(k); v != "" {
			e = append(e, k+"="+v)
		}
	}
	return e
}

// RunResult is one go command. Output is kept in memory (capped), classified, and
// only parts of it ever reach a prompt or a record, after redaction.
type RunResult struct {
	Kind string // pass, fail, buildfail, timeout, norun, error
	Out  string
	Wall time.Duration
}

// runGo runs `go args...` in dir in its own process group and kills the group on timeout.
func runGo(dir, home string, timeout time.Duration, args ...string) RunResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir, cmd.Env = dir, goEnv(home)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	buf := &limitBuf{max: 4 << 20}
	cmd.Stdout, cmd.Stderr = buf, buf
	t0 := time.Now()
	err := cmd.Run()
	r := RunResult{Out: buf.buf.String(), Wall: time.Since(t0)}
	switch {
	case ctx.Err() != nil:
		r.Kind = "timeout"
	case err == nil:
		r.Kind = "pass"
	case strings.Contains(r.Out, "[build failed]") || strings.Contains(r.Out, "[setup failed]") || strings.Contains(r.Out, "cannot find package") || strings.Contains(r.Out, "no Go files"):
		r.Kind = "buildfail"
	case strings.Contains(r.Out, "--- FAIL") || strings.Contains(r.Out, "panic:") || strings.Contains(r.Out, "\nFAIL\t"):
		r.Kind = "fail"
	default:
		r.Kind = "error"
	}
	return r
}

// Harness names what is replayed.
type Harness struct {
	Pkg    string // ./pkg/path relative to the module root
	Fuzz   string
	Repro  string // file name in the corpus directory
	Corpus int    // number of corpus files
}

// Replay runs the reproducer alone (cold input, see the reproduction contract). A
// pass counts only if the go output shows the subtest ran and passed.
func (h Harness) Replay(dir, home string, to time.Duration) RunResult {
	r := runGo(dir, home, to, "test", "-count=1", "-v", "-run", "^"+h.Fuzz+"$/^"+regexp.QuoteMeta(h.Repro)+"$", h.Pkg)
	if r.Kind == "pass" && !strings.Contains(r.Out, "--- PASS: "+h.Fuzz+"/"+h.Repro) {
		r.Kind = "norun"
	}
	return r
}

// Corpus runs the whole harness: every corpus file and f.Add seed.
func (h Harness) CorpusRun(dir, home string, to time.Duration) RunResult {
	r := runGo(dir, home, to, "test", "-count=1", "-v", "-run", "^"+h.Fuzz+"$", h.Pkg)
	if r.Kind == "pass" && (strings.Count(r.Out, "--- PASS: "+h.Fuzz+"/") < h.Corpus || !strings.Contains(r.Out, "--- PASS: "+h.Fuzz+"/"+h.Repro)) {
		r.Kind = "norun"
	}
	return r
}

// Stage is the record of one verification step: a verdict and a hash, not the log.
type Stage struct {
	Name    string `json:"name"`
	Verdict string `json:"verdict"`
	LogSHA  string `json:"log_sha256"`
	WallMS  int64  `json:"wall_ms"`
}

func stage(name string, r RunResult, ok bool) Stage {
	v := r.Kind
	if ok {
		v = "pass"
	}
	return Stage{Name: name, Verdict: v, LogSHA: sum([]byte(r.Out)), WallMS: r.Wall.Milliseconds()}
}

var failNameRe = regexp.MustCompile(`(?m)^\s*--- FAIL: (\S+)`)

// FailedTests lists test names of a go test output (names only).
func FailedTests(out string) string {
	var n []string
	for _, m := range failNameRe.FindAllStringSubmatch(out, 8) {
		n = append(n, m[1])
	}
	if len(n) == 0 {
		return "no test named"
	}
	return strings.Join(n, ", ")
}

// Verify runs the four steps on a patched copy and returns the outcome. The first
// failing step ends it.
func Verify(h Harness, dir, home string, to time.Duration, repro [][]byte) (outcome, reason string, stages []Stage) {
	r := h.Replay(dir, home, to)
	stages = append(stages, stage("reproducer", r, r.Kind == "pass"))
	if r.Kind != "pass" {
		return "repro-still-fails", "reproducer replay: " + r.Kind + "\n" + ExtractFailure(r.Out, dir, repro, 800).Message, stages
	}
	r = h.CorpusRun(dir, home, to)
	stages = append(stages, stage("harness-corpus", r, r.Kind == "pass"))
	if r.Kind != "pass" {
		return "repro-still-fails", "harness corpus: " + r.Kind + "; failed: " + FailedTests(r.Out), stages
	}
	r = runGo(dir, home, to, "test", "-count=1", "./...")
	stages = append(stages, stage("module-tests", r, r.Kind == "pass"))
	if r.Kind != "pass" {
		return "broke-tests", fmt.Sprintf("module tests: %s; failed: %s", r.Kind, FailedTests(r.Out)), stages
	}
	r = runGo(dir, home, to, "vet", "./...")
	stages = append(stages, stage("vet", r, r.Kind == "pass"))
	if r.Kind != "pass" {
		return "vet-failed", "go vet:\n" + firstLines(strings.ReplaceAll(r.Out, dir, "<module>"), 10), stages
	}
	return "verified-fix", "", stages
}

func firstLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[:n]
	}
	return strings.Join(ls, "\n")
}
