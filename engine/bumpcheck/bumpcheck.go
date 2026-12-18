// Package bumpcheck answers, for a change of go.mod, one question: on the inputs
// we already keep, does the code of the bumped libraries behave differently from
// the code we had? It lists the modules whose version changed, maps them to the
// fuzz targets (vdiffplan), and replays the kept inputs of each target on the old
// and the new tree (vdiffsweep -> vdiff --focus). One result record per target
// holds counts, class counts and 12-digit input digests; never an input, an input
// name, crash text or the replay's stderr.
//
// A difference is a lead for a person to read, not a finding, and never a
// verdict on which version is right: the output uses neutral class names and the
// word "regression" appears nowhere in it.
//
// Nothing is fetched: a module whose tree is not under --trees is reported as
// "tree missing". The replay runs third-party code, so a run that replays
// anything needs GATE=ALLOW (a run that only reports missing trees or missing
// inputs does not).
package bumpcheck

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/keyorixhq/corobix/engine/fuzzconf"
	"github.com/keyorixhq/corobix/engine/vdiffplan"
	"github.com/keyorixhq/corobix/engine/vdiffsweep"
)

// Lead is stored in the JSON and printed as the one lead line of the Markdown.
const Lead = "A difference is a lead for a person to read, not a finding: it says the behaviour on a kept input changed, not which version is right."

// States of a target and of a module.
const (
	StateNoDiff    = "no-diff"
	StateDiffers   = "differs"
	StateTreeMiss  = "tree-missing"
	StateNoInputs  = "no-inputs"
	StateError     = "error"
	StateNoTargets = "no-targets" // module level only: no fuzz target exercises the library
)

// Change is a module whose version differs between the two go.mod files.
type Change struct {
	Module string `json:"module"`
	Old    string `json:"old"`
	New    string `json:"new"`
	Kind   string `json:"kind"` // direct or indirect, as the NEW go.mod says
}

// Target is the result record of one target.
type Target struct {
	Target     string         `json:"target"`
	Library    string         `json:"library"`
	Old        string         `json:"old"`
	New        string         `json:"new"`
	State      string         `json:"state"`
	Reason     string         `json:"reason,omitempty"` // tree name, discover failure or replay outcome; never input or crash text
	InputFiles int            `json:"input_files"`
	Inputs     int            `json:"inputs_replayed"`
	Differing  int            `json:"differing_inputs"`
	Classes    map[string]int `json:"classes,omitempty"`
	Digests    []string       `json:"input_digests,omitempty"` // 12 hex digits of SHA-256 of the differing inputs
	Changed    int            `json:"changed_functions"`
	Reached    int            `json:"changed_functions_reached"`
	Lead       string         `json:"lead"`
}

// Module is one row of the table.
type Module struct {
	Library   string `json:"library"`
	Old       string `json:"old"`
	New       string `json:"new"`
	Kind      string `json:"kind"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
	Targets   int    `json:"targets_checked"`
	Inputs    int    `json:"inputs_replayed"`
	Differing int    `json:"differing_inputs"`
	Changed   int    `json:"changed_functions"`
	Reached   int    `json:"changed_functions_reached"`
}

// Report is the whole result.
type Report struct {
	Modules []Module `json:"modules"`
	Targets []Target `json:"targets"`
	Added   []string `json:"added_modules,omitempty"`   // in the new go.mod only: nothing to compare
	Removed []string `json:"removed_modules,omitempty"` // in the old go.mod only
	Lead    string   `json:"lead"`
}

// GoModInfo is a parsed go.mod plus which requires are marked `// indirect`.
type GoModInfo struct {
	vdiffplan.GoMod
	Indirect map[string]bool
}

// ParseGoMod reuses vdiffplan.ParseGoMod and adds the `// indirect` marks.
func ParseGoMod(b []byte) (GoModInfo, error) {
	gm, err := vdiffplan.ParseGoMod(strings.NewReader(string(b)))
	if err != nil {
		return GoModInfo{}, err
	}
	info := GoModInfo{GoMod: gm, Indirect: map[string]bool{}}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	block := ""
	for sc.Scan() {
		raw := sc.Text()
		code, comment, _ := strings.Cut(raw, "//")
		f := strings.Fields(code)
		if len(f) == 0 {
			continue
		}
		if block != "" {
			if f[0] == ")" {
				block = ""
				continue
			}
			if block == "require" && len(f) >= 2 && strings.HasPrefix(strings.TrimSpace(comment), "indirect") {
				info.Indirect[strings.Trim(f[0], `"`)] = true
			}
			continue
		}
		if len(f) == 2 && f[1] == "(" {
			block = f[0]
			continue
		}
		if f[0] == "require" && len(f) >= 3 && strings.HasPrefix(strings.TrimSpace(comment), "indirect") {
			info.Indirect[strings.Trim(f[1], `"`)] = true
		}
	}
	return info, sc.Err()
}

// Changes lists the modules required by both go.mod files with different
// versions (sorted), and the modules only one of them requires.
func Changes(oldG, newG GoModInfo) (ch []Change, added, removed []string) {
	for m, nv := range newG.Require {
		ov, ok := oldG.Require[m]
		switch {
		case !ok:
			added = append(added, m)
		case ov != nv:
			k := "direct"
			if newG.Indirect[m] {
				k = "indirect"
			}
			ch = append(ch, Change{Module: m, Old: ov, New: nv, Kind: k})
		}
	}
	for m := range oldG.Require {
		if _, ok := newG.Require[m]; !ok {
			removed = append(removed, m)
		}
	}
	sort.Slice(ch, func(i, j int) bool { return ch[i].Module < ch[j].Module })
	sort.Strings(added)
	sort.Strings(removed)
	return
}

// Inputs of Check. Scan and Run are the injection points of the tests; Main
// fills them with discovery and the process runner.
type Inputs struct {
	Old, New    GoModInfo
	Targets     []fuzzconf.Target
	Libs        map[string]string // target id -> library, as vdiff-plan --libs
	IDs         map[string]string // target id -> discover id, as vdiff-plan --ids
	InputsDir   string
	Trees       string
	RowBudget   string
	FocusMax    string
	Scan        vdiffplan.ScanFunc
	SweepRunner vdiffsweep.Runner
	Stderr      io.Writer
	// GateOK says GATE=ALLOW is set.
	GateOK bool
}

// ErrGate is returned by Check when something must be replayed and GATE is not ALLOW.
var ErrGate = fmt.Errorf("replaying kept inputs runs third-party code on a rig: it needs the owner's yes and GATE=ALLOW")

// neutral names the vdiff classes without a verdict on either version.
var neutral = map[string]string{
	"fixed-in-latest":      "old-fails-new-returns",
	"regression-in-latest": "old-returns-new-fails",
	"behaviour-change":     "result-differs",
}

func neutralClasses(in map[string]int) map[string]int {
	if len(in) == 0 {
		return nil
	}
	out := map[string]int{}
	for k, v := range in {
		if n, ok := neutral[k]; ok {
			k = n
		}
		out[k] += v
	}
	return out
}

// Check runs the whole check. The error is a failure of the tool (gate, temp
// directory, the sweep refusing the plan), never a difference.
func Check(in Inputs) (Report, error) {
	rep := Report{Modules: []Module{}, Targets: []Target{}, Lead: Lead}
	changes, added, removed := Changes(in.Old, in.New)
	rep.Added, rep.Removed = added, removed

	// The go.mod used to map targets to libraries: the new requires, with the
	// changed modules at their LOWER version, so that Select finds them "behind".
	sel := vdiffplan.GoMod{Module: in.New.Module, Require: map[string]string{}, Replaced: map[string]bool{}}
	for m, v := range in.New.Require {
		sel.Require[m] = v
	}
	newer := map[string]string{}
	byMod := map[string]Change{}
	notComparable := map[string]bool{}
	for _, c := range changes {
		byMod[c.Module] = c
		lo, hi := c.Old, c.New
		if vdiffplan.Newer(lo, hi) {
			lo, hi = hi, lo
		} else if !vdiffplan.Newer(hi, lo) {
			notComparable[c.Module] = true
		}
		sel.Require[c.Module], newer[c.Module] = lo, hi
	}
	replaced := map[string]bool{}
	for m := range in.Old.Replaced {
		replaced[m] = true
	}
	for m := range in.New.Replaced {
		replaced[m] = true
	}
	for m := range replaced {
		if _, ok := byMod[m]; ok {
			sel.Replaced[m] = true
		}
	}
	plan := vdiffplan.Select(in.Targets, sel, newer, in.Libs, in.InputsDir)

	var runnable vdiffplan.Plan
	runnable.Module, runnable.Lead = plan.Module, vdiffplan.Lead
	var recs []Target
	for _, r := range plan.Rows {
		c := byMod[r.Library]
		t := Target{Target: r.Target, Library: r.Library, Old: c.Old, New: c.New, InputFiles: r.InputFiles, Lead: Lead}
		switch {
		case notComparable[r.Library]:
			t.State, t.Reason = StateError, "the two versions are not comparable as Go module versions"
		case r.KeptInputs != vdiffplan.KeptYes:
			t.State = StateNoInputs
		default:
			var miss []string
			for _, v := range []string{c.Old, c.New} {
				if !isDir(vdiffplan.TreeDir(in.Trees, r.Library, v)) {
					miss = append(miss, filepath.Base(vdiffplan.TreeDir(in.Trees, r.Library, v)))
				}
			}
			if len(miss) > 0 {
				t.State, t.Reason = StateTreeMiss, "tree missing: "+strings.Join(miss, ", ")
			}
		}
		if t.State != "" {
			recs = append(recs, t)
			continue
		}
		// vdiff replays the OLD tree as the pinned one and the NEW tree as the other.
		r.Pinned, r.Newer = c.Old, c.New
		runnable.Rows = append(runnable.Rows, r)
	}
	vdiffplan.Resolve(&runnable, in.Targets, in.Trees, in.IDs, in.Scan)
	for _, s := range runnable.Skipped {
		c := byMod[libraryOf(plan.Rows, s.Target)]
		recs = append(recs, Target{Target: s.Target, Library: c.Module, Old: c.Old, New: c.New,
			State: StateError, Reason: s.Reason, InputFiles: filesOf(plan.Rows, s.Target), Lead: Lead})
	}

	if len(runnable.Rows) > 0 {
		if !in.GateOK {
			return rep, ErrGate
		}
		got, err := replay(in, runnable)
		if err != nil {
			return rep, err
		}
		recs = append(recs, got...)
	}

	sort.Slice(recs, func(i, j int) bool { return recs[i].Target < recs[j].Target })
	rep.Targets = recs
	for _, c := range changes {
		rep.Modules = append(rep.Modules, aggregate(c, recs, replaced[c.Module]))
	}
	if rep.Targets == nil {
		rep.Targets = []Target{}
	}
	return rep, nil
}

func libraryOf(rows []vdiffplan.Row, id string) string {
	for _, r := range rows {
		if r.Target == id {
			return r.Library
		}
	}
	return ""
}

func filesOf(rows []vdiffplan.Row, id string) int {
	for _, r := range rows {
		if r.Target == id {
			return r.InputFiles
		}
	}
	return 0
}

// replay runs the sweep driver over the runnable rows and reads its records.
// The sweep's own directory is temporary: a stale record of an earlier run can
// never be taken for this run's result.
func replay(in Inputs, p vdiffplan.Plan) ([]Target, error) {
	tmp, err := os.MkdirTemp("", "bump-check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	planFile := filepath.Join(tmp, "plan.json")
	if err := os.WriteFile(planFile, b, 0o600); err != nil {
		return nil, err
	}
	recDir := filepath.Join(tmp, "records")
	args := []string{"--plan", planFile, "--trees", in.Trees, "--inputs", in.InputsDir, "--out", recDir}
	if in.RowBudget != "" {
		args = append(args, "--row-budget", in.RowBudget)
	}
	if in.FocusMax != "" {
		args = append(args, "--focus-max", in.FocusMax)
	}
	stderr := in.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	// exit 1 means a row ended in error or timeout: that is a record, not a tool failure.
	if code := vdiffsweep.Main(args, io.Discard, stderr, in.SweepRunner); code > 1 {
		return nil, fmt.Errorf("the replay driver refused the plan (exit %d)", code)
	}
	var out []Target
	for _, r := range p.Rows {
		t := Target{Target: r.Target, Library: r.Library, Old: r.Pinned, New: r.Newer, InputFiles: r.InputFiles, Lead: Lead}
		rb, err := os.ReadFile(filepath.Join(recDir, r.Target+".json"))
		if err != nil {
			return nil, fmt.Errorf("no result record for %s", r.Target)
		}
		var rec vdiffsweep.Record
		if err := json.Unmarshal(rb, &rec); err != nil {
			return nil, fmt.Errorf("unreadable result record for %s", r.Target)
		}
		t.Inputs, t.Differing = rec.Inputs, rec.Differences
		t.Classes, t.Digests = neutralClasses(rec.Classes), rec.Digests
		if rec.Focus != nil {
			t.Changed, t.Reached = rec.Focus.Changed, rec.Focus.Reached
		}
		switch rec.Outcome {
		case vdiffsweep.OutDifferences:
			t.State = StateDiffers
		case vdiffsweep.OutNoDifference:
			t.State = StateNoDiff
		case vdiffsweep.OutNoInputs:
			t.State = StateNoInputs
		case vdiffsweep.OutNoTree:
			t.State, t.Reason = StateTreeMiss, "tree missing"
		default: // error, timeout, nothing-to-compare
			t.State, t.Reason = StateError, "replay outcome: "+rec.Outcome
		}
		out = append(out, t)
	}
	return out, nil
}

// aggregate folds the target records of one module into its table row. Order of
// precedence: differs, error, no-diff, tree-missing, no-inputs, no-targets.
func aggregate(c Change, recs []Target, replaced bool) Module {
	m := Module{Library: c.Module, Old: c.Old, New: c.New, Kind: c.Kind}
	seen := map[string]bool{}
	for _, t := range recs {
		if t.Library != c.Module {
			continue
		}
		seen[t.State] = true
		if t.State == StateDiffers || t.State == StateNoDiff {
			m.Targets++
		}
		m.Inputs += t.Inputs
		m.Differing += t.Differing
		m.Changed += t.Changed
		m.Reached += t.Reached
		if t.State == StateError && m.Reason == "" {
			m.Reason = t.Reason
		}
	}
	switch {
	case replaced:
		m.State, m.Reason = StateError, "the library is replaced in go.mod: the version is not what is built"
	case seen[StateDiffers]:
		m.State = StateDiffers
	case seen[StateError]:
		m.State = StateError
	case seen[StateNoDiff]:
		m.State = StateNoDiff
	case seen[StateTreeMiss]:
		m.State = StateTreeMiss
	case seen[StateNoInputs]:
		m.State = StateNoInputs
	default:
		m.State = StateNoTargets
	}
	return m
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// AnyDiffers says whether any module is in the state differs.
func (r Report) AnyDiffers() bool {
	for _, m := range r.Modules {
		if m.State == StateDiffers {
			return true
		}
	}
	return false
}

// GitShow returns the content of path at ref in the repository at dir
// (`git show ref:path`). It is a local read: git is not asked to fetch.
func GitShow(dir, ref, path string) ([]byte, error) {
	cmd := exec.Command("git", "-C", dir, "show", ref+":"+path)
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git show %s:%s failed", ref, path)
	}
	return b, nil
}
