// Package vdiff replays kept inputs of a target on two builds of one module and
// reports the inputs on which the two behave differently.
//
// Why: crash-only fuzzing of one version cannot see a silent behaviour change
// between the pinned version of a dependency and a newer one. A Go binary cannot
// link two versions of one module, so the generated harness is built twice (once
// per tree) and each build prints one digest line per input (harness/vdiff.go.txt):
// a result word and a hash of a normalised form of the results. This package runs
// those builds and compares the lines. It makes no network connection and imports
// no HTTP client: finding the other tree is the caller's business.
//
// A difference is a LEAD for a human, never a finding: it is not counted by the
// recall benchmark and not added to the registry. Input bytes never appear in
// anything this package returns; an input is named by its file name and a digest.
package vdiff

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/target"
)

// Result words of one call.
const (
	WordOK      = "ok"
	WordError   = "error"   // a result of type error is non-nil
	WordPanic   = "panic"   // a Go panic, or a fatal runtime error that ended the process (stack overflow, out of memory)
	WordTimeout = "timeout" // the call ran past the time limit
)

// Classes of a difference.
const (
	FixedInLatest      = "fixed-in-latest"      // the pinned version panics or times out, the other does not
	RegressionInLatest = "regression-in-latest" // the reverse
	BehaviourChange    = "behaviour-change"     // the result word or the normalised results differ, no panic or timeout involved
)

// Lead is printed with every report: what a difference is and is not.
const Lead = "A difference is a lead for a person to read, not a finding: it is not counted by the recall benchmark and is not added to the registry."

// Digest is what one build did on one input.
type Digest struct {
	Input string `json:"input"` // file name
	Word  string `json:"word"`
	Norm  bool   `json:"norm"` // Hash is the hash of the normalised results
	Hash  string `json:"hash,omitempty"`
	Note  string `json:"note,omitempty"`
}

// Difference is one input on which the builds disagree. It carries the file
// name and a digest of the input, never its bytes.
type Difference struct {
	Input         string `json:"input"`
	InputDigest   string `json:"input_digest"` // first 12 hex digits of SHA-256 of the file
	Class         string `json:"class"`
	Pinned        string `json:"pinned"` // result word
	Other         string `json:"other"`
	OutputDiffers bool   `json:"output_differs,omitempty"` // same word, different normalised results
	// Reaches lists the changed functions (file and name) the input reaches in the
	// pinned build. Set only when focus was asked for (ApplyFocus).
	Reaches []string `json:"reaches_changed,omitempty"`
}

// Report is the comparison of two builds on the same inputs.
type Report struct {
	Inputs      int          `json:"inputs"`
	Differences []Difference `json:"differences"`
	// Normalised is true when every input was compared on its results as well as
	// its result word. When false, Note says why for the inputs that were not.
	Normalised bool   `json:"normalised"`
	WordOnly   int    `json:"word_only_inputs"`
	Note       string `json:"note,omitempty"`
	// Focus is set only when focus was asked for (ApplyFocus); without it the
	// report and its JSON are what they were.
	Focus *Focus `json:"focus,omitempty"`
}

func bad(w string) bool { return w == WordPanic || w == WordTimeout }

// Classify compares what two builds did on one input. It returns "" when they
// do not differ. Two builds that both fail (panic or timeout) are not compared:
// the panic text is not digested, and a crash against a hang is not a change in
// what the library accepts. Normalised results are compared only when both
// builds produced them.
func Classify(pinned, other Digest) (class string, outputDiffers bool) {
	switch {
	case bad(pinned.Word) && !bad(other.Word):
		return FixedInLatest, false
	case !bad(pinned.Word) && bad(other.Word):
		return RegressionInLatest, false
	case bad(pinned.Word) && bad(other.Word):
		return "", false
	case pinned.Word != other.Word:
		return BehaviourChange, false
	case pinned.Norm && other.Norm && pinned.Hash != other.Hash:
		return BehaviourChange, true
	}
	return "", false
}

// Compare builds the report. inputDigest maps an input name to its digest.
func Compare(pinned, other []Digest, inputDigest map[string]string) Report {
	rep := Report{Differences: []Difference{}, Normalised: true}
	om := map[string]Digest{}
	for _, d := range other {
		om[d.Input] = d
	}
	notes := map[string]bool{}
	for _, p := range pinned {
		o, ok := om[p.Input]
		if !ok {
			continue
		}
		rep.Inputs++
		if !bad(p.Word) && !bad(o.Word) && !(p.Norm && o.Norm) {
			rep.Normalised = false
			rep.WordOnly++
			for _, n := range []string{p.Note, o.Note} {
				if n != "" {
					notes[n] = true
				}
			}
		}
		if c, od := Classify(p, o); c != "" {
			rep.Differences = append(rep.Differences, Difference{Input: p.Input, InputDigest: inputDigest[p.Input], Class: c, Pinned: p.Word, Other: o.Word, OutputDiffers: od})
		}
	}
	sort.Slice(rep.Differences, func(i, j int) bool { return rep.Differences[i].Input < rep.Differences[j].Input })
	var ns []string
	for n := range notes {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	if len(ns) > 0 {
		rep.Note = "compared on the result word only for " + fmt.Sprint(rep.WordOnly) + " input(s): " + strings.Join(ns, "; ")
	}
	return rep
}

// Parse reads the lines the generated test prints. started is false when the
// test never began (the harness did not build, or no input was found).
func Parse(output string) (started bool, ds []Digest) {
	sc := bufio.NewScanner(strings.NewReader(output))
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "CRBXFZ-VDIFF-START ") {
			started = true
			continue
		}
		const p = "CRBXFZ-VDIFF "
		if !strings.HasPrefix(l, p) {
			continue
		}
		var d Digest
		if err := json.Unmarshal([]byte(l[len(p):]), &d); err != nil || d.Input == "" {
			continue
		}
		ds = append(ds, d)
	}
	return started, ds
}

// Stage copies the kept input (a file, or the regular files of a directory) into
// a new directory and returns it with the sorted file names, and a digest of each.
func Stage(input string) (dir string, names []string, digests map[string]string, err error) {
	st, err := os.Stat(input)
	if err != nil {
		return "", nil, nil, err
	}
	var srcs []string
	if st.IsDir() {
		es, err := os.ReadDir(input)
		if err != nil {
			return "", nil, nil, err
		}
		for _, e := range es {
			if e.Type().IsRegular() {
				srcs = append(srcs, filepath.Join(input, e.Name()))
			}
		}
	} else {
		srcs = []string{input}
	}
	if len(srcs) == 0 {
		return "", nil, nil, fmt.Errorf("no input files in %s", input)
	}
	dir, err = os.MkdirTemp("", "crbxfz-vdiff-in-")
	if err != nil {
		return "", nil, nil, err
	}
	digests = map[string]string{}
	for _, s := range srcs {
		b, err := os.ReadFile(s)
		if err != nil {
			os.RemoveAll(dir)
			return "", nil, nil, err
		}
		n := filepath.Base(s)
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			os.RemoveAll(dir)
			return "", nil, nil, err
		}
		sum := sha256.Sum256(b)
		digests[n] = hex.EncodeToString(sum[:])[:12]
		names = append(names, n)
	}
	sort.Strings(names)
	return dir, names, digests, nil
}

// copyFiles puts the named files of src into a new directory.
func copyFiles(src string, names []string) (string, error) {
	dir, err := os.MkdirTemp("", "crbxfz-vdiff-run-")
	if err != nil {
		return "", err
	}
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(src, n))
		if err != nil {
			os.RemoveAll(dir)
			return "", err
		}
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
	}
	return dir, nil
}

// Env is the environment of the go command that runs the harness. offline
// forbids the go command to reach a module proxy; otherwise proxy, when set, is
// the only one it may ask.
func Env(offline bool, proxy string) []string {
	env := harness.GoEnv()
	has := func(k string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, k+"=") {
				return true
			}
		}
		return false
	}
	if !has("CRBXFZ_CALL_TIMEOUT") {
		env = append(env, "CRBXFZ_CALL_TIMEOUT=10s")
	}
	if !has("CRBXFZ_HEAP_MIB") {
		env = append(env, "CRBXFZ_HEAP_MIB=2048")
	}
	switch {
	case offline:
		env = append(env, "GOPROXY=off", "GOSUMDB=off")
	case proxy != "":
		env = append(env, "GOPROXY="+proxy)
	}
	return env
}

var timeoutRe = regexp.MustCompile(`crbx-fz: timeout:`)

// tail is the last lines of s, for an error message about a build.
func tail(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, "\n")
}

// Run replays the staged inputs (names, in dir) through the harness of t under
// root and returns one digest per input. When the process dies on an input (a
// timeout, a stack overflow, running out of memory), that input is recorded as
// a timeout or a panic and the replay resumes with the inputs after it.
func Run(root string, t target.Target, dir string, names []string, env []string) ([]Digest, error) {
	pending := append([]string(nil), names...)
	var out []Digest
	rel := "./" + filepath.ToSlash(t.HarnessDir)
	for round := 0; len(pending) > 0 && round <= len(names); round++ {
		work, err := copyFiles(dir, pending)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-run", "^"+harness.VdiffName(t)+"$", "-v", rel)
		cmd.Dir = root
		cmd.Env = append(append([]string(nil), env...), "CRBXFZ_INPUT="+work)
		b, runErr := cmd.CombinedOutput()
		cancel()
		os.RemoveAll(work)
		started, ds := Parse(string(b))
		if !started {
			msg := "the replay test did not start"
			if runErr != nil {
				msg += ": " + runErr.Error()
			}
			return nil, fmt.Errorf("%s\n%s", msg, tail(string(b), 15))
		}
		done := map[string]bool{}
		for _, d := range ds {
			if !done[d.Input] {
				done[d.Input] = true
				out = append(out, d)
			}
		}
		var rest []string
		for _, n := range pending {
			if !done[n] {
				rest = append(rest, n)
			}
		}
		if len(rest) > 0 && runErr == nil {
			return out, fmt.Errorf("the replay test ended cleanly with %d input(s) not run", len(rest))
		}
		if len(rest) > 0 {
			// The process ended before the end of the list: the first input without a line was running.
			d := Digest{Input: rest[0], Word: WordPanic, Note: "the process ended on this input (fatal runtime error)"}
			if timeoutRe.Match(b) {
				d.Word, d.Note = WordTimeout, "the call ran past the time limit"
			}
			out = append(out, d)
			rest = rest[1:]
		}
		pending = rest
	}
	if len(pending) > 0 {
		return out, fmt.Errorf("replay did not finish: %d input(s) left", len(pending))
	}
	return out, nil
}

// WriteText prints the report for a person.
func WriteText(w io.Writer, targetID, pinnedLabel, otherLabel string, r Report) {
	fmt.Fprintf(w, "vdiff %s: %d input(s), %s against %s\n", targetID, r.Inputs, pinnedLabel, otherLabel)
	if r.Normalised {
		fmt.Fprintln(w, "compared on the result word and on a hash of the normalised results")
	} else if r.Note != "" {
		fmt.Fprintln(w, r.Note)
	}
	if len(r.Differences) == 0 {
		fmt.Fprintln(w, "no difference")
	}
	for _, d := range r.Differences {
		extra := ""
		if d.OutputDiffers {
			extra = ", results differ"
		}
		if r.Focus != nil {
			extra += fmt.Sprintf(", reaches %d changed function(s)", len(d.Reaches))
		}
		fmt.Fprintf(w, "  %-20s %s (sha256 %s): pinned %s, other %s%s\n", d.Class, d.Input, d.InputDigest, d.Pinned, d.Other, extra)
	}
	if f := r.Focus; f != nil {
		fmt.Fprintf(w, "focus: %d changed or removed function(s), %d reached by at least one input; differences on inputs that reach changed functions are listed first\n", f.Changed, f.Reached)
		if f.Note != "" {
			fmt.Fprintln(w, f.Note)
		}
	}
	if len(r.Differences) > 0 {
		fmt.Fprintln(w, Lead)
	}
}
