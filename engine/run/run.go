// Package run fuzzes one harnessed target and turns what happened into a
// finding. It is the part shared by `crbx-fz selftest` (planted bugs) and
// `crbx-fz quick` (a real module): the same fuzz call, the same replay of the
// saved failing input, the same classification, so a clean selftest says
// something about what quick reports.
package run

import (
	"context"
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
	// Note is set instead of Class when the fuzz worker died or hung but nothing
	// can be shown to fail: the saved input passes on replay, or none was saved.
	// It is reported as "not reproduced" and is not a finding.
	Note string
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
	o := fuzzOnce(root, t, d)
	if o.Class == triage.ClassUnknown || o.Note != "" {
		if again := fuzzOnce(root, t, d); again.Class != "" {
			o = again
		}
	}
	return o
}

func fuzzOnce(root string, t target.Target, d time.Duration) Outcome {
	o := Outcome{Target: t.ID}
	ctx, cancel := context.WithTimeout(context.Background(), d+3*time.Minute)
	defer cancel()
	rel := "./" + filepath.ToSlash(t.HarnessDir)
	args := []string{"test", "-run", "^$", "-fuzz", "^" + t.FuzzFunc + "$", "-fuzztime", d.Round(time.Second).String(),
		"-fuzzminimizetime", "10s", "-parallel", strconv.Itoa(2), rel}
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = root
	// A short call limit keeps a hang quick.
	cmd.Env = append(harness.GoEnv(), "CRBXFZ_CALL_TIMEOUT=1s", "CRBXFZ_HEAP_MIB=1024")
	out, err := cmd.CombinedOutput()
	o.Output = string(out)
	if !failedRe.MatchString(o.Output) && err == nil {
		return o
	}
	// When the fuzz worker dies (stack overflow, out of memory, a hang) the fuzz
	// output only says "terminated unexpectedly": the cause is in the output of
	// replaying the saved failing input, so classify that.
	text, replayed := o.Output, false
	if m := failingRe.FindStringSubmatch(o.Output); m != nil {
		o.Input = m[1]
		if !filepath.IsAbs(o.Input) {
			o.Input = filepath.Join(root, t.HarnessDir, o.Input)
		}
		if rp := replay(root, t, m[2]); rp != "" {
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

// replay runs the saved failing input once through its harness and returns the output.
func replay(root string, t target.Target, runExpr string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-run", "^"+runExpr+"$", "./"+filepath.ToSlash(t.HarnessDir))
	cmd.Dir = root
	cmd.Env = append(harness.GoEnv(), "CRBXFZ_CALL_TIMEOUT=1s", "CRBXFZ_HEAP_MIB=1024")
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
	Own       []triage.Frame // frames of the code under test, innermost first
	Input     string         // path of the saved failing input on this machine ("" when none); never written to a report
	Replayed  bool           // the saved input fails again when replayed alone
	Confirm   *Confirmation  // measured confirmation of a cost finding, nil for other classes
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
