// Package gate gives a generated fuzz harness a measured verdict before it is
// fuzzed. It takes four checks from the evaluation of OSS-Fuzz-Gen (Google, 2024),
// which keeps or drops a model-written target by them:
//
//	A  compiles           the harness package builds; the first error line is kept
//	B  self-crash         the harness does not fail on its own seeds through its own code
//	C  reach              the seeds execute at least one statement of the target package
//	D  against a human    covered lines of the target package, generated harness against a
//	                      human-written Fuzz function that calls the same function (information only)
//
// The verdict is one of: pass (A, B and C ok), compile-error, harness-fault, no-reach.
// D never fails a harness. A rejected harness is not fuzzed and is never counted as a
// finding or as "no bugs found".
//
// Gate is pure: everything that starts a process or reads a file goes through the
// Runner, so the rule is tested with hand-written fixtures and the generated code is
// never executed in a test. A later harness-repair loop calls Gate(target, runner) and
// reads GateResult (Verdict, FirstError); this package has no loop, no model call and no
// network access.
package gate

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/keyorixhq/corobix/engine/triage"
)

// Verdicts.
const (
	VerdictPass         = "pass"
	VerdictCompileError = "compile-error"
	VerdictHarnessFault = "harness-fault" // the harness fails on its own seeds in generated code: not a finding
	VerdictNoReach      = "no-reach"      // reach not shown: the seeds execute no statement of the target package
)

// Values of check A (Compile).
const (
	CompileOK    = "ok"
	CompileError = "error"
)

// Values of check B (SelfCrash).
const (
	SelfOK           = "ok"            // the seeds replay without a failure
	SelfFault        = "harness-fault" // a seed fails and the failing top frame is in generated code
	SelfTargetFail   = "target-fail"   // a seed fails inside the target or on a check of the harness: not the harness's fault (a candidate finding for the seed-hit path)
	SelfUnattributed = "unattributed"  // a seed fails with no frame to attribute (a timeout, a hang)
)

// Values of check C (Reach).
const (
	ReachFunction = "function" // a statement of the target function was executed
	ReachPackage  = "package"  // a statement of the target package, not of the function itself
	ReachNone     = "none"
)

// Values of check D (Diff).
const (
	DiffAdded   = "added"   // the generated harness covers lines the human one does not, and loses none
	DiffSame    = "same"    // the same lines
	DiffLost    = "lost"    // the human harness covers lines the generated one does not
	DiffNA      = "n/a"     // the module has no human Fuzz function for this target
	DiffUnknown = "unknown" // there is one, but a coverage run could not say
)

// Skipped marks a check that was not run because an earlier one decided the verdict.
const Skipped = "skipped"

// Target is what the gate needs to know about one generated harness. It is its own
// type so that the package does not depend on the target list.
type Target struct {
	ID         string // pkg.Func, as in the target list
	FuzzFunc   string // the generated Fuzz function
	HarnessDir string // relative to the module root
	PkgDir     string // absolute directory of the target package
	PkgPath    string // import path of the target package
	PkgName    string
	Name       string // the called function; for a pair the decoder
	Recv       string // receiver type name, "" for a function
	File       string // absolute path of the file declaring Name
	Line       int    // first line of the declaration
	EndLine    int    // last line of the declaration, 0 when unknown (reach is then package-wide only)
}

// Lines is a set of covered source lines, keyed "file.go:LINE" (base file name: all of them
// are in one package). It holds counts of places, never source text.
type Lines map[string]bool

// Human is a human-written Fuzz function that calls the target function.
type Human struct {
	Dir  string // absolute directory of its package
	File string // absolute path of its test file
	Func string // its name
}

// Runner is everything the gate needs from the outside world. The production one is
// harness.NewGateRunner; the tests use fixtures. Generated code runs only in Replay and
// Cover; Compile only builds.
type Runner interface {
	// Compile builds the test package of the harness. out is the compiler output.
	Compile(t Target) (out string, err error)
	// Replay runs the Fuzz function over its seeds only (no fuzzing, deterministic) and
	// returns the go test output; err is non-nil when it failed.
	Replay(t Target) (out string, err error)
	// Cover runs the seeds of the Fuzz function fn in the test package dir (relative to the
	// module root, or absolute) with coverage of the package coverPkg (absolute) and returns
	// the executed lines.
	Cover(dir, fn, coverPkg string) (Lines, error)
	// Human is the static scan for a human-written Fuzz function calling the same function;
	// nil when there is none.
	Human(t Target) (*Human, error)
}

// GateResult is the verdict and the four values. It is what the report prints and what the
// repair loop reads: Verdict says whether to fuzz, FirstError says what to repair.
type GateResult struct {
	Verdict    string `json:"verdict"`
	Compile    string `json:"compile"`              // A: ok | error
	SelfCrash  string `json:"self_crash"`           // B: ok | harness-fault | target-fail | unattributed | skipped
	Reach      string `json:"reach"`                // C: function | package | none | skipped
	Diff       string `json:"diff"`                 // D: added | same | lost | n/a | unknown | skipped
	Added      int    `json:"diff_added,omitempty"` // D counts: lines only the generated harness covers
	Same       int    `json:"diff_same,omitempty"`  // lines both cover
	Lost       int    `json:"diff_lost,omitempty"`  // lines only the human harness covers
	Human      string `json:"human_fuzz,omitempty"` // name of the human Fuzz function D compared with
	FirstError string `json:"first_error,omitempty"`
}

// Rejected says the harness must not be fuzzed.
func (g GateResult) Rejected() bool { return g.Verdict != VerdictPass }

// Line is the one short report line of a target.
func (g GateResult) Line(name string) string {
	d := g.Diff
	if g.Diff == DiffAdded || g.Diff == DiffSame || g.Diff == DiffLost {
		d = fmt.Sprintf("%s(+%d =%d -%d)", g.Diff, g.Added, g.Same, g.Lost)
	}
	return fmt.Sprintf("gate %-13s %s  compile=%s self-crash=%s reach=%s diff=%s", g.Verdict, name, g.Compile, g.SelfCrash, g.Reach, d)
}

// CompileFailure is the result for a harness that is already known not to compile (the
// compile step of validate said so, with msg).
func CompileFailure(msg string) GateResult {
	return GateResult{Verdict: VerdictCompileError, Compile: CompileError, SelfCrash: Skipped, Reach: Skipped, Diff: Skipped, FirstError: clip(msg)}
}

// Gate runs the four checks on one generated harness. A runs first and decides alone when
// it fails; then B; C needs the seeds to run. D is information and is computed whenever a
// coverage profile of the generated harness exists.
func Gate(t Target, r Runner) GateResult {
	g := GateResult{Compile: CompileOK, SelfCrash: Skipped, Reach: Skipped, Diff: DiffNA}
	human, herr := r.Human(t)
	hasHuman := herr == nil && human != nil
	if hasHuman {
		g.Human = human.Func
	}
	if herr != nil {
		g.Diff = DiffUnknown
	}

	// A
	if out, err := r.Compile(t); err != nil {
		g = CompileFailure(FirstCompileError(out, err))
		if hasHuman {
			g.Human = human.Func
		}
		return g
	}

	// B
	reachedByFrame := false
	if out, err := r.Replay(t); err != nil {
		kind, where, msg := ClassifyReplayFailure(out)
		switch kind {
		case SelfFault:
			g.Verdict, g.SelfCrash = VerdictHarnessFault, SelfFault
			g.FirstError = clip("the harness fails on its own seed in generated code at " + where + ": " + msg)
			return g
		case SelfTargetFail:
			g.SelfCrash = SelfTargetFail
			reachedByFrame = true // the call ran: the failure came out of it
			g.FirstError = clip("a seed fails inside the target or on a check of the harness (" + where + "): " + msg)
		default:
			g.Verdict, g.SelfCrash, g.Reach = VerdictNoReach, SelfUnattributed, ReachNone
			g.FirstError = clip("a seed fails with no frame to attribute, reach not shown: " + msg)
			return g
		}
	} else {
		g.SelfCrash = SelfOK
	}

	// C
	var gen Lines
	if reachedByFrame {
		// A failing run writes no usable profile; the failing frame in the target is the evidence.
		g.Reach = ReachPackage
		if hasHuman {
			g.Diff = Skipped
		}
	} else {
		lines, err := r.Cover(t.HarnessDir, t.FuzzFunc, t.PkgDir)
		switch {
		case err != nil:
			g.Verdict, g.Reach = VerdictNoReach, ReachNone
			g.FirstError = clip("reach not shown, the coverage run failed: " + err.Error())
			if hasHuman {
				g.Diff = Skipped
			}
			return g
		case len(lines) == 0:
			g.Verdict, g.Reach = VerdictNoReach, ReachNone
			g.FirstError = "no statement of the target package was executed by the seeds"
			if hasHuman {
				g.Diff = Skipped
			}
			return g
		}
		gen = lines
		g.Reach = ReachPackage
		if inFunction(lines, t) {
			g.Reach = ReachFunction
		}
	}
	g.Verdict = VerdictPass

	// D: information only; nothing below changes the verdict.
	if hasHuman && gen != nil {
		hl, err := r.Cover(human.Dir, human.Func, t.PkgDir)
		if err != nil {
			g.Diff = DiffUnknown
		} else {
			g.Added, g.Same, g.Lost = DiffCounts(gen, hl)
			switch {
			case g.Lost > 0:
				g.Diff = DiffLost
			case g.Added > 0:
				g.Diff = DiffAdded
			default:
				g.Diff = DiffSame
			}
		}
	}
	return g
}

// inFunction says whether a line of the target function was executed.
func inFunction(l Lines, t Target) bool {
	if t.EndLine == 0 || t.File == "" {
		return false
	}
	base := t.File
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	for n := t.Line; n <= t.EndLine; n++ {
		if l[fmt.Sprintf("%s:%d", base, n)] {
			return true
		}
	}
	return false
}

// DiffCounts is the set difference of covered lines: added = only generated, same = both,
// lost = only the human harness.
func DiffCounts(gen, human Lines) (added, same, lost int) {
	for k := range gen {
		if human[k] {
			same++
		} else {
			added++
		}
	}
	for k := range human {
		if !gen[k] {
			lost++
		}
	}
	return
}

var compileLine = regexp.MustCompile(`(?m)^\S+\.go:\d+:\d+: .+$`)

// FirstCompileError is the first error line of compiler output, the repair loop's input.
func FirstCompileError(out string, err error) string {
	if m := compileLine.FindString(out); m != "" {
		return clip(m)
	}
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			return clip(l)
		}
	}
	if err != nil {
		return clip(err.Error())
	}
	return "the harness does not compile"
}

const generatedDir = "/.crbx-fz/harness/"

// ClassifyReplayFailure says whose failure a failed seed replay is. SelfFault: the first
// frame that is neither the Go runtime nor the testing package is in generated code (the
// frames come from triage.Frames, innermost first). SelfTargetFail: that frame is in the
// target, or a check of the harness fired after the call ran. Anything with no such frame
// (a timeout, a hang, a build failure) is unattributed. where is "file.go:LINE" or "".
func ClassifyReplayFailure(out string) (kind, where, msg string) {
	msg = triage.Message(out)
	if strings.Contains(out, "crbx-fz: timeout") || strings.Contains(out, "all goroutines are asleep") {
		return SelfUnattributed, "", msg
	}
	if strings.Contains(out, "panic: crbx-fz:") || (strings.Contains(out, "crbx-fz: ") && !strings.Contains(out, "panic: ")) {
		// a check of the generated guard fired on a call that ran (round trip, cost, memory)
		return SelfTargetFail, "check of the harness", msg
	}
	for _, f := range triage.Frames(out) {
		if strings.HasPrefix(f.Func, "runtime.") || strings.HasPrefix(f.Func, "testing.") || strings.HasPrefix(f.Func, "reflect.") ||
			strings.HasPrefix(f.Func, "panic(") || strings.HasPrefix(f.Func, "created by") ||
			strings.Contains(f.File, "/src/runtime/") || strings.Contains(f.File, "/src/testing/") {
			continue
		}
		short := f.File
		if i := strings.LastIndexByte(short, '/'); i >= 0 {
			short = short[i+1:]
		}
		where = fmt.Sprintf("%s:%d", short, f.Line)
		if strings.Contains(f.File, generatedDir) {
			return SelfFault, where, msg
		}
		return SelfTargetFail, where, msg
	}
	return SelfUnattributed, "", msg
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return s
}
