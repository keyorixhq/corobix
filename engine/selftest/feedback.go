package selftest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/harness"
)

// The fuzzer must get coverage feedback. A run without it looks impressive
// (very many executions per second) but never finds an input that reaches new
// code, so it hunts blind. The signature is many executions and zero new
// interesting inputs on a target with plenty of branches. This check runs the
// toolchain's own fuzzing on a small branchy function and requires new
// interesting inputs to appear.

const feedbackName = "coverage feedback is active"

const feedbackMod = "module feedback\n\ngo 1.22\n"

const feedbackSrc = `package feedback

func F(b []byte) int {
	n := 0
	for _, c := range b {
		if c > 100 {
			n++
		}
		if n > 2 && c == 7 {
			n += 2
		}
		if n > 5 && c < 3 {
			n -= 1
		}
	}
	return n
}
`

const feedbackTest = `package feedback

import "testing"

func FuzzF(f *testing.F) {
	f.Add([]byte("a"))
	f.Fuzz(func(t *testing.T, b []byte) { F(b) })
}
`

// Progress is the last status line of a go test -fuzz run.
type Progress struct {
	Execs          int64
	PerSec         float64
	NewInteresting int
}

var progressRe = regexp.MustCompile(`fuzz: elapsed: \S+, execs: (\d+) \((\d+)/sec\), new interesting: (\d+)`)

// ParseProgress reads the fuzz status lines and returns the one with the most
// executions (the final line of a finished run shows 0/sec, so the rate comes
// from the best line). ok is false when there is no status line at all.
func ParseProgress(output string) (p Progress, ok bool) {
	for _, m := range progressRe.FindAllStringSubmatch(output, -1) {
		execs, _ := strconv.ParseInt(m[1], 10, 64)
		rate, _ := strconv.ParseFloat(m[2], 64)
		ni, _ := strconv.Atoi(m[3])
		if !ok || execs >= p.Execs {
			if rate < p.PerSec && execs == p.Execs {
				rate = p.PerSec
			}
			p = Progress{Execs: execs, PerSec: rate, NewInteresting: ni}
			ok = true
		}
	}
	return p, ok
}

// JudgeFeedback turns a progress line into a check. Pure, so it can be tested
// without fuzzing.
func JudgeFeedback(p Progress, ok bool) Check {
	c := Check{Name: feedbackName, Want: "executions and new interesting inputs"}
	switch {
	case !ok:
		c.Got = "no fuzz status line in the output"
	case p.Execs == 0:
		c.Got = "no executions"
	case p.NewInteresting == 0:
		c.Got = fmt.Sprintf("%d executions (%.0f/sec) but no new interesting input: fuzzing without coverage feedback", p.Execs, p.PerSec)
	default:
		c.Got = fmt.Sprintf("%d executions (%.0f/sec), %d new interesting", p.Execs, p.PerSec, p.NewInteresting)
		c.Pass = true
	}
	return c
}

// CheckFeedback fuzzes the branchy function for d in a throwaway module.
func CheckFeedback(d time.Duration) Check {
	dir, err := os.MkdirTemp("", "crbxfz-feedback")
	if err != nil {
		return Check{Name: feedbackName, Want: "executions and new interesting inputs", Got: err.Error()}
	}
	defer os.RemoveAll(dir)
	// The toolchain keeps a fuzz corpus per package path in its cache: a path
	// seen before starts from inputs that already found everything, and the run
	// reports no new interesting input. Every run gets a path of its own.
	mod := strings.Replace(feedbackMod, "module feedback", "module feedback"+filepath.Base(dir), 1)
	for name, body := range map[string]string{"go.mod": mod, "f.go": feedbackSrc, "f_test.go": feedbackTest} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			return Check{Name: feedbackName, Want: "executions and new interesting inputs", Got: err.Error()}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), d+2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-run", "^$", "-fuzz", "^FuzzF$", "-fuzztime", d.Round(time.Second).String(), "-parallel", "2", ".")
	cmd.Dir = dir
	cmd.Env = harness.GoEnv()
	out, _ := cmd.CombinedOutput()
	p, ok := ParseProgress(string(out))
	return JudgeFeedback(p, ok)
}
