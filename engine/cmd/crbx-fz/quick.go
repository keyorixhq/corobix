package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/changed"
	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/finding"
	"github.com/keyorixhq/corobix/engine/fuzzconf"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/known"
	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/sarif"
)

const defaultQuickTime = 20 * time.Second

type quickOut struct {
	Module   string        `json:"module"`
	Fuzzed   int           `json:"fuzzed"`
	NotRun   []string      `json:"not_run,omitempty"`
	Findings []quickFinder `json:"findings"`
}

type quickFinder struct {
	Target    string `json:"target"`
	Class     string `json:"class"`
	Rating    string `json:"rating"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Signature string `json:"signature"`
	// Checks after the finding. Absent when not asked for or not applicable.
	ReplayedAlone bool                `json:"replayed_alone,omitempty"` // the kept input fails again when replayed alone
	Confirmation  *fzrun.Confirmation `json:"confirmation,omitempty"`   // cost findings: measured again in a quiet process
	Against       *againstOut         `json:"against,omitempty"`        // --against: the same input on another tree
	Newer         *newerOut           `json:"newer,omitempty"`          // --newer: the same input on the newest version in the module cache
	Known         *knownOut           `json:"known,omitempty"`          // --known: advisories that name this package
}

// cmdQuick is the one-command path for a project that has nothing set up:
// discover, write and check the harnesses, fuzz each target for a short time,
// classify what failed and report it (text, and SARIF for code scanning).
func cmdQuick(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("quick", flag.ContinueOnError)
	fs.SetOutput(stderr)
	per := fs.Duration("time", 0, "fuzzing time per target (default: DEFAULT_FUZZTIME of --conf, else 20s)")
	max := fs.Int("max", 10, "fuzz at most this many targets (0 = all)")
	exclude := fs.String("exclude", "", "comma-separated substrings of package paths to skip")
	since := fs.String("since", "", "fuzz only functions in packages with Go files changed since this git ref (for a pull request: the base branch)")
	only := fs.String("target", "", "fuzz only the target with this id (as shown by discover)")
	conf := fs.String("conf", "", "a corobix fuzz.conf: MODULE_DIR and DEFAULT_FUZZTIME are read from it (never executed)")
	sarifPath := fs.String("sarif", "", "write SARIF 2.1.0 results to this file (- for stdout)")
	findingsDir := fs.String("findings", "", "write one registry record (finding.json, schema "+finding.Schema+") per finding into this directory")
	asJSON := fs.Bool("json", false, "machine-readable summary on stdout")
	keep := fs.Bool("keep", false, "keep DIR/.crbx-fz when nothing was found (it is kept when something was)")
	against := fs.String("against", "", "check each finding's kept input on this other tree of the same module (for example the fixed version): same problem there = not tied to the difference between the trees")
	newer := fs.Bool("newer", false, "check each finding's kept input on the newest version of the module in the local module cache (no network)")
	latest := fs.Bool("latest", false, "with --newer: ask the Go module proxy for the latest release and check that when the cache is behind; USES THE NETWORK and sends the module path only")
	proxy := fs.String("proxy", defaultProxy, "Go module proxy used by --latest")
	knownFlag := fs.Bool("known", false, "look each finding up in the OSV advisory database; USES THE NETWORK and sends the module path only")
	osvURL := fs.String("osv-url", known.DefaultURL, "OSV query endpoint used by --known")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "crbx-fz quick: at most one DIR")
		return 2
	}
	dir := ""
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	budget := *per
	if *conf != "" {
		c, err := fuzzconf.Read(*conf)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
		for _, k := range c.Ignored {
			fmt.Fprintf(stderr, "crbx-fz quick: %s in %s needs shell expansion; ignored (write a plain value)\n", k, *conf)
		}
		if c.BadFuzzTime != "" {
			fmt.Fprintf(stderr, "crbx-fz quick: DEFAULT_FUZZTIME %q is not a duration; ignored\n", c.BadFuzzTime)
		}
		if dir == "" && c.ModuleDir != "" {
			dir = c.ModuleDir
			if !filepath.IsAbs(dir) {
				dir = filepath.Join(filepath.Dir(*conf), dir)
			}
		}
		if budget == 0 {
			budget = c.FuzzTime
		}
	}
	if dir == "" {
		dir = "."
	}
	if budget == 0 {
		budget = defaultQuickTime
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz quick:", err)
		return 2
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	var ex []string
	if *exclude != "" {
		ex = strings.Split(*exclude, ",")
	}
	limit := *max
	if *only != "" || *since != "" {
		limit = 0 // choose from every target, cap afterwards
	}
	res, err := discover.Scan(discover.Options{Root: root, Exclude: ex, Max: limit})
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz quick:", err)
		return 2
	}
	targets := res.Targets
	if *only != "" {
		targets = nil
		for _, t := range res.Targets {
			if t.ID == *only {
				targets = append(targets, t)
			}
		}
		if len(targets) == 0 {
			fmt.Fprintf(stderr, "crbx-fz quick: no target %q in %s\n", *only, res.Module)
			return 2
		}
	}
	if *since != "" {
		files, err := changed.Files(root, *since)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
		targets = changed.Filter(targets, files)
		if *max > 0 && len(targets) > *max {
			targets = targets[:*max]
		}
		if len(targets) == 0 {
			fmt.Fprintf(stderr, "crbx-fz quick: no fuzz target in code changed since %s\n", *since)
			return emptyQuick(*sarifPath, *asJSON, res.Module, stdout, stderr)
		}
	}
	logf := func(f string, a ...interface{}) { fmt.Fprintf(stderr, f+"\n", a...) }
	if err := harness.Generate(root, targets, harness.Options{}); err != nil {
		fmt.Fprintln(stderr, "crbx-fz quick:", err)
		return 2
	}
	harness.Validate(root, targets, logf)

	out := quickOut{Module: res.Module, Findings: []quickFinder{}}
	var found []fzrun.Finding
	for _, t := range targets {
		if t.Status != harness.StatusValidated && t.Status != harness.StatusUnchecked {
			out.NotRun = append(out.NotRun, t.DisplayName()+": "+t.Status+" "+t.StatusNote)
			continue
		}
		logf("fuzzing %s for %s", t.DisplayName(), budget)
		out.Fuzzed++
		o := fzrun.FuzzOne(root, t, budget)
		if o.Class != "" {
			found = append(found, fzrun.Analyze(t, o, res.Module))
		} else if o.Note != "" {
			out.NotRun = append(out.NotRun, t.DisplayName()+": not reproduced: "+o.Note)
		}
	}
	found = fzrun.Dedupe(found)
	otherRoot := ""
	if *against != "" {
		o, err := filepath.Abs(*against)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
		if r, err := filepath.EvalSymlinks(o); err == nil {
			o = r
		}
		otherRoot = o
	}
	for _, f := range found {
		file, line := f.Location(root)
		q := quickFinder{Target: f.Target.ID, Class: f.Class, Rating: f.Rating.Label, File: file, Line: line, Signature: f.Signature,
			ReplayedAlone: f.Replayed, Confirmation: f.Confirm}
		if otherRoot != "" {
			logf("checking %s on %s", f.Target.ID, otherRoot)
			a := compare(f, otherRoot)
			q.Against = &a
		}
		if *newer {
			logf("checking %s on the newest %s in the module cache", f.Target.ID, res.Module)
			n := checkNewer(root, res.Module, f, latestFor(*latest, *proxy))
			q.Newer = &n
		}
		if *knownFlag {
			logf("looking up %s in %s", f.Target.ID, *osvURL)
			k := lookupKnown(*osvURL, res.Module, f)
			q.Known = &k
		}
		out.Findings = append(out.Findings, q)
	}

	if *sarifPath != "" {
		if err := writeSarif(*sarifPath, stdout, sarif.Build(version, found, root)); err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
	}
	if *findingsDir != "" {
		recs := make([]finding.Record, 0, len(found))
		for _, f := range found {
			recs = append(recs, finding.New(f, finding.Options{
				Module: res.Module, Version: version, Root: root, Commit: headCommit(root), Now: time.Now(),
			}))
		}
		paths, err := finding.WriteDir(*findingsDir, recs)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
		for _, p := range paths {
			fmt.Fprintln(stderr, "wrote", p)
		}
	}
	switch {
	case *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	case *sarifPath == "-":
		// stdout carries the SARIF document; the summary goes to stderr
		printQuick(stderr, out, found)
	default:
		printQuick(stdout, out, found)
	}
	if len(found) == 0 && !*keep {
		_ = os.RemoveAll(harness.WorkDir(root))
	} else {
		fmt.Fprintf(stderr, "kept %s (reproduce with: crbx-fz quick --target <id> %s)\n", harness.WorkDir(root), dir)
	}
	if len(found) > 0 {
		return 1
	}
	return 0
}

// emptyQuick reports a run with nothing to fuzz as a clean result: a pull
// request that touches no fuzzable code must not fail, and its SARIF is valid.
func emptyQuick(sarifPath string, asJSON bool, module string, stdout, stderr io.Writer) int {
	if sarifPath != "" {
		if err := writeSarif(sarifPath, stdout, sarif.Build(version, nil, "")); err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(quickOut{Module: module, Findings: []quickFinder{}})
	}
	return 0
}

// headCommit is the revision of the code under test, "" when root is not a git
// checkout or git is missing: a record without a commit is still valid.
func headCommit(root string) string {
	out, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func writeSarif(path string, stdout io.Writer, l sarif.Log) error {
	if path == "-" {
		return sarif.Write(stdout, l)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := sarif.Write(f, l); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func printQuick(w io.Writer, out quickOut, found []fzrun.Finding) {
	fmt.Fprintf(w, "%s: fuzzed %d target(s), %d finding(s)\n", out.Module, out.Fuzzed, len(found))
	for i, q := range out.Findings {
		fmt.Fprintf(w, "%3d. [%s] %s  %s  %s:%d\n", i+1, q.Rating, q.Target, q.Class, q.File, q.Line)
		fmt.Fprintf(w, "       %s\n", found[i].Rating.Rule)
		if c := q.Confirmation; c != nil {
			fmt.Fprintf(w, "       measured again: %s: %s\n", c.Verdict, c.Reason)
			if c.Error != "" {
				fmt.Fprintf(w, "       (measurement error: %s)\n", c.Error)
			}
		}
		if a := q.Against; a != nil {
			fmt.Fprintf(w, "       on %s: %s", a.Dir, a.Relation)
			switch a.Relation {
			case relBoth:
				fmt.Fprint(w, " (the same input shows it there too: not tied to the difference between the trees)")
			case relOnlyHere:
				fmt.Fprint(w, " (not shown there: may be tied to the difference between the trees)")
			}
			if a.Note != "" {
				fmt.Fprintf(w, " [%s]", a.Note)
			}
			fmt.Fprintln(w)
		}
		if n := q.Newer; n != nil {
			if n.Version == "" || n.Verdict == "" {
				fmt.Fprintf(w, "       newer version: not checked (%s)\n", n.Note)
			} else if n.Source != "proxy" && n.Latest == "" && n.Note != "" {
				fmt.Fprintf(w, "       newest in module cache %s: %s: %s [%s]\n", n.Version, n.Verdict, n.Reason, n.Note)
			} else {
				where := "newest in module cache"
				if n.Source == "proxy" {
					where = "latest release from the proxy"
					if n.CacheOld != "" {
						where += " (module cache is behind: " + n.CacheOld + ")"
					}
				} else if n.Latest != "" {
					where = "latest release (also the newest in the module cache)"
				}
				tail := ""
				if n.Source != "proxy" && n.Latest == "" {
					tail = " (the cache may be behind the latest release: add --latest to check)"
				}
				fmt.Fprintf(w, "       %s %s: %s: %s%s\n", where, n.Version, n.Verdict, n.Reason, tail)
			}
		}
		if k := q.Known; k != nil {
			if len(k.Advisories) == 0 {
				fmt.Fprintf(w, "       known: %s\n", k.Note)
			}
			for _, a := range k.Advisories {
				fmt.Fprintf(w, "       known: %s\n", a.Short())
			}
		}
	}
	for _, n := range out.NotRun {
		fmt.Fprintf(w, "not fuzzed: %s\n", n)
	}
}
