// Package vdiffnight is the nightly driver of the dependency sweep: for each
// row of a vdiff-plan it builds the shared corpus (crbx-fz vdiff-feed) and
// replays it on the pinned and the newer tree (crbx-fz vdiff), then sums the
// differences by class.
//
// It is a dry run unless --run is given, and --run also needs GATE=ALLOW in the
// environment (the sweep is a measurement: it needs the owner's yes). A dry run
// only stats directories and prints the commands it would run. The commands are
// run through a Runner, so the tests use a fake one and replay nothing. This
// package opens no network connection; the replay runs offline (GOPROXY=off).
//
// A difference is a lead for a person to read, not a finding. No input bytes
// appear in the output: inputs are counted, never read here.
package vdiffnight

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/keyorixhq/corobix/engine/vdiffplan"
)

// Lead is printed with every summary.
const Lead = "A difference is a lead for a person to read, not a finding; a dry run measured nothing."

// Statuses of a row.
const (
	Planned = "planned" // dry run: the steps that would run
	Done    = "done"    // replayed, no difference
	Differs = "differences"
	NoReach = "no-reach" // no input reaches changed code: nothing to replay
	Skipped = "skipped"  // a precondition is missing (reason says which)
	Failed  = "failed"   // a step exited with a usage or build error
)

// Row is one target of the night.
type Row struct {
	Target  string         `json:"target"`
	ID      string         `json:"id"` // the id vdiff knows (discover's), same as target unless --ids maps it
	Library string         `json:"library"`
	Pinned  string         `json:"pinned"`
	Newer   string         `json:"newer"`
	Status  string         `json:"status"`
	Reason  string         `json:"reason,omitempty"`
	Corpus  map[string]int `json:"corpus_files,omitempty"` // files per version corpus (counted, never read)
	Kept    *int           `json:"kept,omitempty"`         // inputs in the shared corpus (after a run)
	Classes map[string]int `json:"classes,omitempty"`      // differences by class (after a run)
	Steps   [][]string     `json:"steps,omitempty"`        // the commands, dry run or not
}

// Summary is the result of the night.
type Summary struct {
	Run      bool           `json:"run"` // false for a dry run
	Rows     []Row          `json:"rows"`
	Statuses map[string]int `json:"statuses"`
	Classes  map[string]int `json:"classes"` // differences by class over all rows
	Lead     string         `json:"lead"`
}

// Options is what Drive needs.
type Options struct {
	Trees     string            // DIR/<target>/pinned and DIR/<target>/newer
	Corpora   string            // DIR/<target>/pinned and DIR/<target>/newer: kept inputs of each version
	Out       string            // shared corpora are written to Out/<target>/shared
	IDs       map[string]string // targets.conf id -> discover id
	Max       int               // 0 = no limit
	ShardI, N int               // rows with index%N == I (N 0 or 1 = all)
	Run       bool
	Exe       string // the crbx-fz binary the steps run
}

// Runner runs one command and returns its stdout and exit code. An error means
// the command could not be started.
type Runner interface {
	Run(argv []string) (stdout []byte, code int, err error)
}

// ExecRunner runs the commands as processes, offline.
type ExecRunner struct{}

// Run runs argv with GOPROXY=off.
func (ExecRunner) Run(argv []string) ([]byte, int, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return out.Bytes(), ee.ExitCode(), nil
	}
	return out.Bytes(), 0, err
}

func isDir(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }

func countFiles(dir string) int {
	es, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range es {
		if e.Type().IsRegular() {
			n++
		}
	}
	return n
}

// safeID says whether an id can be one path element.
func safeID(id string) bool {
	return id != "" && id != "." && id != ".." && !strings.ContainsAny(id, "/\\\x00")
}

// Steps returns the two commands of a row.
func Steps(o Options, r Row) [][]string {
	pinned := filepath.Join(o.Trees, r.Target, "pinned")
	newer := filepath.Join(o.Trees, r.Target, "newer")
	shared := filepath.Join(o.Out, r.Target, "shared")
	return [][]string{
		{o.Exe, "vdiff-feed", "--target", r.ID,
			"--corpus", "pinned=" + filepath.Join(o.Corpora, r.Target, "pinned"),
			"--corpus", "newer=" + filepath.Join(o.Corpora, r.Target, "newer"),
			"--against", newer, "--out", shared, "--json", pinned},
		{o.Exe, "vdiff", "--target", r.ID, "--input", shared, "--against", newer, "--focus", "--json", pinned},
	}
}

// Drive runs the night over the rows of plan. A dry run (o.Run false) checks the
// directories and lists the steps; it calls the runner never.
func Drive(plan vdiffplan.Plan, o Options, rn Runner) Summary {
	s := Summary{Run: o.Run, Rows: []Row{}, Statuses: map[string]int{}, Classes: map[string]int{}, Lead: Lead}
	idx := 0
	for _, pr := range plan.Rows {
		i := idx
		idx++
		if o.N > 1 && i%o.N != o.ShardI {
			continue
		}
		if o.Max > 0 && len(s.Rows) >= o.Max {
			break
		}
		id := pr.Target
		if pr.RunID != "" {
			id = pr.RunID
		}
		if m, ok := o.IDs[pr.Target]; ok {
			id = m
		}
		r := Row{Target: pr.Target, ID: id, Library: pr.Library, Pinned: pr.Pinned, Newer: pr.Newer}
		switch {
		case !safeID(pr.Target) || !safeID(id):
			r.Status, r.Reason = Skipped, "target id is not a single path element"
		case pr.KeptInputs == vdiffplan.KeptNo:
			r.Status, r.Reason = Skipped, "no kept inputs"
		case !isDir(filepath.Join(o.Trees, pr.Target, "pinned")) || !isDir(filepath.Join(o.Trees, pr.Target, "newer")):
			r.Status, r.Reason = Skipped, "pinned or newer tree missing under --trees"
		default:
			r.Corpus = map[string]int{
				"pinned": countFiles(filepath.Join(o.Corpora, pr.Target, "pinned")),
				"newer":  countFiles(filepath.Join(o.Corpora, pr.Target, "newer")),
			}
			if r.Corpus["pinned"]+r.Corpus["newer"] == 0 {
				r.Status, r.Reason = Skipped, "no kept inputs in the corpora of either version"
			} else {
				r.Steps = Steps(o, r)
				r.Status = Planned
			}
		}
		if o.Run && r.Status == Planned {
			execute(&r, rn)
		}
		s.Statuses[r.Status]++
		for c, n := range r.Classes {
			s.Classes[c] += n
		}
		s.Rows = append(s.Rows, r)
	}
	return s
}

func fail(r *Row, why string) { r.Status, r.Reason = Failed, why }

func execute(r *Row, rn Runner) {
	out, code, err := rn.Run(r.Steps[0])
	if err != nil || code != 0 {
		fail(r, fmt.Sprintf("vdiff-feed: %s", exitWhy(code, err)))
		return
	}
	var fr struct {
		Kept []json.RawMessage `json:"kept"`
	}
	if err := json.Unmarshal(out, &fr); err != nil {
		fail(r, "vdiff-feed: output is not JSON")
		return
	}
	n := len(fr.Kept)
	r.Kept = &n
	if n == 0 {
		r.Status, r.Reason = NoReach, "no input reaches changed code"
		return
	}
	out, code, err = rn.Run(r.Steps[1])
	if err != nil || code > 1 {
		fail(r, fmt.Sprintf("vdiff: %s", exitWhy(code, err)))
		return
	}
	var vr struct {
		Differences []struct {
			Class string `json:"class"`
		} `json:"differences"`
	}
	if err := json.Unmarshal(out, &vr); err != nil {
		fail(r, "vdiff: output is not JSON")
		return
	}
	if len(vr.Differences) == 0 {
		r.Status = Done
		return
	}
	r.Status, r.Classes = Differs, map[string]int{}
	for _, d := range vr.Differences {
		r.Classes[d.Class]++
	}
}

func exitWhy(code int, err error) string {
	if err != nil {
		return "could not be started"
	}
	return "exit " + strconv.Itoa(code)
}

// WriteText writes the summary as text.
func WriteText(w io.Writer, s Summary) {
	mode := "dry run"
	if s.Run {
		mode = "run"
	}
	fmt.Fprintf(w, "vdiff-night (%s): %d target(s)\n", mode, len(s.Rows))
	for _, r := range s.Rows {
		fmt.Fprintf(w, "  %s\t%s %s -> %s\t%s", r.Target, r.Library, r.Pinned, r.Newer, r.Status)
		switch {
		case r.Reason != "":
			fmt.Fprintf(w, " (%s)", r.Reason)
		case len(r.Classes) > 0:
			fmt.Fprintf(w, " %s", classLine(r.Classes))
		}
		fmt.Fprintln(w)
		if !s.Run {
			for _, st := range r.Steps {
				fmt.Fprintf(w, "      %s\n", strings.Join(st, " "))
			}
		}
	}
	fmt.Fprintf(w, "statuses: %s\n", classLine(s.Statuses))
	if s.Run {
		fmt.Fprintf(w, "classes: %s\n", classLine(s.Classes))
	}
	fmt.Fprintln(w, s.Lead)
}

func classLine(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var p []string
	for _, k := range ks {
		p = append(p, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(p, " ")
}

const usage = "usage: crbx-fz vdiff-night --plan plan.json --trees DIR --corpora DIR [--ids FILE] [--out DIR] [--max-targets N] [--shard I/N] [--run] [--json]"

// Main is `crbx-fz vdiff-night`. Exit 0 (also with leads: the night is a
// measurement, its differences are read by a person), 2 on a usage error or when
// a step failed.
func Main(args []string, stdout, stderr io.Writer) int {
	return mainWith(args, stdout, stderr, ExecRunner{}, os.Getenv)
}

func mainWith(args []string, stdout, stderr io.Writer, rn Runner, getenv func(string) string) int {
	fs := flag.NewFlagSet("vdiff-night", flag.ContinueOnError)
	fs.SetOutput(stderr)
	planF := fs.String("plan", "", "the JSON output of `crbx-fz vdiff-plan --json`")
	trees := fs.String("trees", "", "DIR/<target id>/pinned and DIR/<target id>/newer: the two checkouts of the library")
	corpora := fs.String("corpora", "", "DIR/<target id>/pinned and DIR/<target id>/newer: the kept inputs of each version (only counted here)")
	idsF := fs.String("ids", "", "optional rows `targets.conf id<TAB>discover id` (vdiff wants discover's id)")
	out := fs.String("out", "", "where the shared corpora are written (Out/<target id>/shared); default: a directory next to --corpora")
	maxT := fs.Int("max-targets", 0, "at most N targets (0 = all)")
	shard := fs.String("shard", "", "I/N: only the rows whose index in the plan is I modulo N (spread the sweep over N nights)")
	run := fs.Bool("run", false, "really run the steps (a measurement: needs GATE=ALLOW); without it nothing is run")
	asJSON := fs.Bool("json", false, "JSON instead of text")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	bad := func(msg string) int {
		fmt.Fprintln(stderr, "crbx-fz vdiff-night:", msg)
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if *planF == "" || *trees == "" || *corpora == "" || fs.NArg() > 0 || *maxT < 0 {
		return bad("--plan, --trees and --corpora are required")
	}
	if *run && getenv("GATE") != "ALLOW" {
		return bad("--run is a measurement: it needs the owner's yes, GATE=ALLOW in the environment")
	}
	o := Options{Trees: *trees, Corpora: *corpora, Out: *out, Max: *maxT, Run: *run}
	if o.Out == "" {
		o.Out = filepath.Join(filepath.Dir(filepath.Clean(*corpora)), filepath.Base(filepath.Clean(*corpora))+"-shared")
	}
	if *shard != "" {
		a, b, ok := strings.Cut(*shard, "/")
		i, e1 := strconv.Atoi(a)
		n, e2 := strconv.Atoi(b)
		if !ok || e1 != nil || e2 != nil || n < 1 || i < 0 || i >= n {
			return bad("--shard wants I/N with 0 <= I < N")
		}
		o.ShardI, o.N = i, n
	}
	exe, err := os.Executable()
	if err != nil {
		exe = "crbx-fz"
	}
	o.Exe = exe
	if !*run {
		o.Exe = "crbx-fz" // a dry run prints the command a person would type
	}
	b, err := os.ReadFile(*planF)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-night:", err)
		return 2
	}
	var plan vdiffplan.Plan
	if err := json.Unmarshal(b, &plan); err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-night: plan:", err)
		return 2
	}
	if *idsF != "" {
		lf, err := os.Open(*idsF)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz vdiff-night:", err)
			return 2
		}
		o.IDs, err = vdiffplan.ParseLibs(lf) // the same two-column format
		lf.Close()
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz vdiff-night: --ids:", err)
			return 2
		}
	}
	s := Drive(plan, o, rn)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(s); err != nil {
			fmt.Fprintln(stderr, "crbx-fz vdiff-night:", err)
			return 2
		}
	} else {
		WriteText(stdout, s)
	}
	if s.Statuses[Failed] > 0 {
		return 2
	}
	return 0
}
