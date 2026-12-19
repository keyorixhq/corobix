// Package run fuzzes one harnessed target and turns what happened into a
// finding. It is the part shared by `crbx-fz selftest` (planted bugs) and
// `crbx-fz quick` (a real module): the same fuzz call, the same replay of the
// saved failing input, the same classification, so a clean selftest says
// something about what quick reports.
package run

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/confirm"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

// Outcome is what fuzzing one target produced.
type Outcome struct {
	Target   string
	Class    string // "" when nothing failed
	Output   string // output of the fuzz run
	Text     string // text the class was read from: the replay of the failing input when there was one and it failed, else the fuzz output
	Input    string // absolute path of the saved failing input, "" when none was saved
	Replayed bool   // the saved input fails again when replayed alone
	Confirm  *Confirmation
	// Resource is set by the repeated quiet replay of a timeout or out-of-memory failure
	// (Options.ConfirmRuns); see resource.go. When it did not fail every time Class is
	// triage.ClassResourceFlaky, Resource.Class is the class that was being confirmed, and the
	// outcome is not a finding. (Confirm above is the measured check of cost findings.)
	Resource    *ResourceConfirm
	ConfirmWall time.Duration // time the repeated replay took, 0 when it did not run
	runExpr     string        // go test -run expression that replays Input
	// Note is set instead of Class when the fuzz worker died or hung but nothing
	// can be shown to fail: the saved input passes on replay, or none was saved.
	// It is reported as "not reproduced" and is not a finding.
	Note string
	// Wall is the time spent in go test -fuzz for this target, a second try included
	// (build included; replay and confirmation not).
	Wall time.Duration
	// Usage is set only with Options.Sample, on Linux. Like Wall it covers every try.
	Usage *Usage
}

// Confirmation is the outcome of measuring a kept input again outside
// fuzzing (package confirm). Error is set when the measurement did not run.
type Confirmation struct {
	Verdict  string           `json:"verdict"`
	Doubling float64          `json:"doubling,omitempty"`
	Reason   string           `json:"reason"`
	Results  []confirm.Result `json:"results,omitempty"`
	Error    string           `json:"error,omitempty"`
}

// Measure runs the measured confirmation of input through the harness of t
// under root and sums it up. A failed run is reported, not hidden.
func Measure(root string, t target.Target, input string) *Confirmation {
	rs, _, err := confirm.Run(root, t, input)
	if err != nil {
		return &Confirmation{Verdict: confirm.Failed, Reason: "the measurement did not run", Error: err.Error()}
	}
	v, d, why := confirm.Overall(rs)
	return &Confirmation{Verdict: v, Doubling: d, Reason: why, Results: rs}
}

const notReproducedNote = "the fuzz worker stopped (hang or hard exit) but the failing input does not fail on replay; most likely a call that ran past the time limit under load, not a defect"

var failedRe = regexp.MustCompile(`(?m)^--- FAIL|Failing input written to|^panic: |^fatal error: `)
var failingRe = regexp.MustCompile(`(?s)Failing input written to (\S+).*?go test -run=(\S+)`)

// FuzzOne runs go test -fuzz on one harness and classifies the failure, if any.
// A failure that could not be classified is tried once more: when a fuzz worker
// dies hard the failing input is sometimes not saved, so there is nothing to
// replay, and a second run usually saves it.
func FuzzOne(root string, t target.Target, d time.Duration) Outcome {
	return FuzzOneWith(root, t, d, Options{})
}

// Options changes how a target is fuzzed.
type Options struct {
	// ASan builds a cgo target with AddressSanitizer (go test -asan) so memory
	// errors in C code are reported instead of corrupting memory or killing the
	// process unseen. It applies only to targets of a package that uses cgo; use
	// ASanSupported first, the build fails on a platform without it.
	ASan bool
	// Overlay is the path of a go build overlay file (go test -overlay): the run sees
	// the files it replaces instead of the ones on disk. Package health uses it to run a
	// harness against a changed copy of the function it guards.
	Overlay string
	// NoMinimize switches off input minimization (-fuzzminimizetime 0). Go minimizes every
	// input that adds coverage, for up to the minimize time each, and the workers do no fuzzing
	// meanwhile: on a target where one call costs milliseconds (an RSA verify) that was measured at
	// 195 executions in 30 s against 600,000 without it. A caller that only asks whether the harness
	// fails (package health) has no use for small inputs.
	NoMinimize bool
	// Sample measures CPU time and resident memory of the go test process tree
	// (Linux only, see ResourcesSupported; elsewhere nothing is measured).
	Sample bool
	// Parallel is the -parallel of the fuzz process (0 = 2, what it always was).
	Parallel int
	// Env is added last to the environment of the go processes of the run (a later entry wins).
	// Concurrent units (--jobs) use it to give each one its own TMPDIR and, with
	// --private-cache, its own GOCACHE (which holds the fuzz cache).
	Env []string
	// ConfirmRuns, when above 0, replays a timeout or out-of-memory failure that many times in a
	// quiet process before it counts (see resource.go). 0 = no confirmation, what every caller
	// other than quick does (controls are never retried).
	ConfirmRuns int
	// Replayer replaces the go test replay of the confirmation; tests inject a fake one.
	Replayer Replayer
}

func (o Options) parallel() int {
	if o.Parallel > 0 {
		return o.Parallel
	}
	return 2
}

// buildFlags are the go test flags that decide how the code is built.
func (o Options) buildFlags(t target.Target) []string {
	var f []string
	if o.UsesASan(t) {
		f = append(f, "-asan")
	}
	if o.Overlay != "" {
		f = append(f, "-overlay="+o.Overlay)
	}
	return f
}

// ReplayFlags and ReplayEnv are the go test flags and environment that make a replay build like the
// fuzz run (the sanitizer), for package confirm's Reproduce.
func (o Options) ReplayFlags(t target.Target) []string { return o.buildFlags(t) }

// ReplayEnv: see ReplayFlags.
func (o Options) ReplayEnv(t target.Target) []string {
	if !o.UsesASan(t) {
		return nil
	}
	env := []string{"CGO_ENABLED=1"}
	if os.Getenv("ASAN_OPTIONS") == "" {
		env = append(env, "ASAN_OPTIONS=detect_leaks=0")
	}
	return env
}

// ASanSupported says whether go test -asan exists on this platform. The Go
// toolchain documents it for linux/amd64, linux/arm64 and linux/loong64.
func ASanSupported(goos, goarch string) (bool, string) {
	if goos == "linux" && (goarch == "amd64" || goarch == "arm64" || goarch == "loong64") {
		return true, ""
	}
	return false, "go test -asan is available on linux/amd64, linux/arm64 and linux/loong64, not on " + goos + "/" + goarch +
		"; run the cgo targets on such a host (see cgo/README.md for the other sanitizers and their platforms)"
}

// UsesASan reports whether the target is built with the sanitizer under o.
func (o Options) UsesASan(t target.Target) bool { return o.ASan && t.Cgo }

// fuzzArgs is the go test command line that fuzzes the target.
func fuzzArgs(t target.Target, d time.Duration, o Options) []string {
	args := append([]string{"test", "-run", "^$"}, o.buildFlags(t)...)
	mt := "10s"
	if o.NoMinimize {
		mt = "0s"
	}
	return append(args, "-fuzz", "^"+t.FuzzFunc+"$", "-fuzztime", d.Round(time.Second).String(),
		"-fuzzminimizetime", mt, "-parallel", strconv.Itoa(o.parallel()), "./"+filepath.ToSlash(t.HarnessDir))
}

// goEnv is the environment of a run. Leak reports are switched off for the
// sanitizer unless the caller set ASAN_OPTIONS: a leak at process exit is a
// different question from a memory error on an input (cgo/rss and cgo/lsan ask it).
func goEnv(t target.Target, o Options) []string {
	env := append(harness.GoEnv(), "CRBXFZ_CALL_TIMEOUT="+callLimit, "CRBXFZ_HEAP_MIB=1024")
	if o.UsesASan(t) {
		env = append(env, "CGO_ENABLED=1")
		if os.Getenv("ASAN_OPTIONS") == "" {
			env = append(env, "ASAN_OPTIONS=detect_leaks=0")
		}
	}
	return append(env, o.Env...)
}

// FuzzOneWith is FuzzOne with options.
func FuzzOneWith(root string, t target.Target, d time.Duration, opt Options) Outcome {
	o := fuzzOnce(root, t, d, opt)
	if o.Class == triage.ClassUnknown || o.Note != "" {
		again := fuzzOnce(root, t, d, opt)
		wall, usage := o.Wall+again.Wall, o.Usage.add(again.Usage)
		if again.Class != "" {
			o = again
		}
		o.Wall, o.Usage = wall, usage
	}
	return confirmOutcome(root, t, o, opt)
}

func fuzzOnce(root string, t target.Target, d time.Duration, opt Options) Outcome {
	o := Outcome{Target: t.ID}
	ctx, cancel := context.WithTimeout(context.Background(), d+3*time.Minute)
	defer cancel()
	quiet.RLock() // a confirmation replay of another target waits for this run (resource.go)
	defer quiet.RUnlock()
	cmd := exec.CommandContext(ctx, "go", fuzzArgs(t, d, opt)...)
	cmd.Dir = root
	// A short call limit keeps a hang quick.
	cmd.Env = goEnv(t, opt)
	var out []byte
	var err error
	start := time.Now()
	if opt.Sample {
		out, o.Usage, err = combinedOutputSampled(cmd)
	} else {
		out, err = cmd.CombinedOutput()
	}
	o.Wall = time.Since(start)
	o.Output = string(out)
	if !failedRe.MatchString(o.Output) && err == nil {
		return o
	}
	// When the fuzz worker dies (stack overflow, out of memory, a hang) the fuzz
	// output only says "terminated unexpectedly": the cause is in the output of
	// replaying the saved failing input, so classify that.
	text, replayed := o.Output, false
	if m := failingRe.FindStringSubmatch(o.Output); m != nil {
		o.Input, o.runExpr = m[1], m[2]
		if !filepath.IsAbs(o.Input) {
			o.Input = filepath.Join(root, t.HarnessDir, o.Input)
		}
		if rp := replay(root, t, m[2], opt); rp != "" {
			text, replayed = rp, true
			o.Replayed = failedRe.MatchString(rp)
			// A replay that passes carries no failure text: classifying from it
			// gave "unclassified" for a cost finding whose input only fails in
			// the noisy fuzz process. Then the fuzz output is the evidence.
			if !o.Replayed && triage.Classify(o.Output) != triage.ClassUnknown {
				text = o.Output
			}
		}
	}
	o.Text = text
	o.Class = triage.Classify(text)
	if o.Class == triage.ClassUnknown && NotReproduced(o.Output, text, replayed) {
		o.Class, o.Note = "", notReproducedNote
		return o
	}
	if o.Class == triage.ClassUnknown && !failedRe.MatchString(o.Output) {
		o.Class = "" // go test errored for another reason (build, setup): not a finding
	}
	// A cost finding is measured again in a quiet process: the check inside the
	// fuzzer can fire on noise and the input often passes a plain replay.
	if o.Class == triage.ClassSuperlinear && o.Input != "" {
		o.Confirm = Measure(root, t, o.Input)
	}
	return o
}

// replayArgs is the go test command line that replays one saved input. It is built
// like the fuzz run (same sanitizer) so a memory error shows up again.
func replayArgs(t target.Target, runExpr string, o Options) []string {
	args := append([]string{"test", "-count=1"}, o.buildFlags(t)...)
	return append(args, "-run", "^"+runExpr+"$", "./"+filepath.ToSlash(t.HarnessDir))
}

// replay runs the saved failing input once through its harness and returns the output.
func replay(root string, t target.Target, runExpr string, opt Options) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", replayArgs(t, runExpr, opt)...)
	cmd.Dir = root
	cmd.Env = goEnv(t, opt)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// Finding is one root cause: what failed, where, how bad, and how it was
// identified. It never carries the crashing input.
type Finding struct {
	Target    target.Target
	Class     string
	Signature string
	Message   string
	Rating    triage.Rating
	Own       []triage.Frame   // frames of the code under test, innermost first
	Input     string           // path of the saved failing input on this machine ("" when none); never written to a report
	Replayed  bool             // the saved input fails again when replayed alone
	Confirm   *Confirmation    // measured confirmation of a cost finding, nil for other classes
	Resource  *ResourceConfirm // repeated quiet replay of a timeout or out-of-memory failure, nil otherwise
}

// withConfirmation adjusts the rating by what the quiet measurement showed:
// an unconfirmed cost finding is probably noise and says so, a confirmed one
// carries the measured factor.
func withConfirmation(r triage.Rating, c *Confirmation) triage.Rating {
	if c == nil {
		return r
	}
	switch c.Verdict {
	case confirm.NotConfirmed:
		return triage.Rating{Label: "NEEDS HUMAN", Rule: "The cost check fired while fuzzing, but measuring the kept input again in a quiet process did not show cost growing faster than linearly (" + c.Reason + "). It may be noise from the fuzzer's own threads, or it needs a larger or different input.", Confidence: "low"}
	case confirm.Confirmed:
		r.Rule += " Measured again outside fuzzing: " + c.Reason + "."
		r.Confidence = "high"
	case confirm.Inconclusive:
		r.Rule += " Measured again outside fuzzing, not clear enough: " + c.Reason + "."
	}
	return r
}

// Analyze builds the finding for a failed outcome. module is the module path of
// the code under test.
func Analyze(t target.Target, o Outcome, module string) Finding {
	fr := triage.Frames(o.Text)
	own := triage.Own(fr, module)
	msg := triage.Message(o.Text)
	return Finding{
		Target:    t,
		Class:     o.Class,
		Signature: triage.Signature(o.Class, t.ID, own),
		Message:   msg,
		Rating:    withConfirmation(triage.Rubric(o.Class, t.Name, msg, own), o.Confirm),
		Own:       own,
		Input:     o.Input,
		Replayed:  o.Replayed,
		Confirm:   o.Confirm,
		Resource:  o.Resource,
	}
}

// Dedupe keeps the first finding for each signature, in order.
func Dedupe(fs []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range fs {
		if seen[f.Signature] {
			continue
		}
		seen[f.Signature] = true
		out = append(out, f)
	}
	return out
}

// Location is where to point a reader: the innermost frame of the code under
// test that lies inside root, else the declaration of the fuzzed function.
func (f Finding) Location(root string) (file string, line int) {
	prefix := strings.TrimSuffix(root, "/") + "/"
	for _, fr := range f.Own {
		if strings.HasPrefix(fr.File, prefix) && !strings.Contains(fr.File, "/.crbx-fz/") && fr.Line > 0 {
			return strings.TrimPrefix(fr.File, prefix), fr.Line
		}
	}
	file = strings.TrimPrefix(f.Target.File, prefix)
	return file, f.Target.Line
}

// RuntimeMessage is the only text of a failed run that may leave the machine in
// a report: the message of a Go runtime error (index out of range, nil
// dereference), which the runtime builds from numbers and not from the input.
// Every other class gives "".
func (f Finding) RuntimeMessage() string {
	if f.Class != triage.ClassPanicIndex && f.Class != triage.ClassPanicNil {
		return ""
	}
	s := strings.Join(strings.Fields(f.Message), " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

var passRe = regexp.MustCompile(`(?m)^(ok\s|PASS$)`)
var workerGoneRe = regexp.MustCompile(`terminated unexpectedly|hung or terminated`)

// NotReproduced says whether an unclassifiable failure is only a stopped fuzz
// worker with nothing to show: the saved failing input was replayed and passes,
// or the worker stopped and no input was saved at all. A replay that fails in a
// way the classifier does not know stays a finding (unclassified, a person looks).
func NotReproduced(output, replayText string, replayed bool) bool {
	if replayed {
		return passRe.MatchString(replayText) && !strings.Contains(replayText, "--- FAIL") && !strings.Contains(replayText, "panic:")
	}
	return workerGoneRe.MatchString(output)
}
