package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/confirm"
	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/known"
	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
)

// Relations between the tree a finding came from and the tree it is checked on.
const (
	relBoth      = "both"       // the same input shows the problem in both trees: not tied to what differs between them
	relOnlyHere  = "only-here"  // only in the tree it was found in
	relOnlyThere = "only-there" // only in the other tree (the measurement here did not confirm)
	relNeither   = "neither"    // not shown in either
	relUnknown   = "unknown"    // a measurement was unclear or did not run
)

// againstOut is what checking a finding's kept input on another tree showed.
type againstOut struct {
	Dir      string  `json:"dir"`
	Verdict  string  `json:"verdict"` // confirmed / not-confirmed / inconclusive / failed for a cost finding; fails / passes for others
	Doubling float64 `json:"doubling,omitempty"`
	Reason   string  `json:"reason,omitempty"`
	Relation string  `json:"relation"`
	Note     string  `json:"note,omitempty"`
}

// newerOut is what the same input does on a newer version of the module found in the local module cache.
type newerOut struct {
	Version  string  `json:"version"`
	Source   string  `json:"source,omitempty"`       // "module cache" or "proxy"
	Latest   string  `json:"latest,omitempty"`       // latest release the proxy reported (--latest only)
	CacheOld string  `json:"cache_newest,omitempty"` // newest version in the module cache, when it is behind Latest
	Verdict  string  `json:"verdict"`
	Doubling float64 `json:"doubling,omitempty"`
	Reason   string  `json:"reason,omitempty"`
	Note     string  `json:"note,omitempty"`
}

type knownOut struct {
	Advisories []known.Advisory `json:"advisories,omitempty"`
	Note       string           `json:"note,omitempty"`
}

var failedRe = regexp.MustCompile(`(?m)^--- FAIL|^panic: |^fatal error: `)

// prepareTarget finds the target with this id in the tree at root and writes
// its harness there. clean removes the work directory again when this call
// created it.
func prepareTarget(root, id string) (t target.Target, clean func(), note string) {
	clean = func() {}
	if _, err := os.Stat(harness.WorkDir(root)); os.IsNotExist(err) {
		clean = func() { _ = os.RemoveAll(harness.WorkDir(root)) }
	}
	res, err := discover.Scan(discover.Options{Root: root, Max: 0})
	if err != nil {
		return t, clean, "scan failed: " + err.Error()
	}
	for _, c := range res.Targets {
		if c.ID == id {
			ts := []target.Target{c}
			if err := harness.Generate(root, ts, harness.Options{}); err != nil {
				return t, clean, "harness failed: " + err.Error()
			}
			if ts[0].Status == harness.StatusRejected {
				return t, clean, "harness rejected: " + ts[0].StatusNote
			}
			return ts[0], clean, ""
		}
	}
	return t, clean, "the target does not exist in this tree"
}

// replayOn copies a kept input into the harness of t and runs it once.
func replayOn(root string, t target.Target, input string) (failed bool, out string, err error) {
	b, err := os.ReadFile(input)
	if err != nil {
		return false, "", err
	}
	dir := filepath.Join(root, t.HarnessDir, "testdata", "fuzz", t.FuzzFunc)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, "", err
	}
	name := "crbxfz_against_" + filepath.Base(input)
	dst := filepath.Join(dir, name)
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		return false, "", err
	}
	defer os.Remove(dst)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-run", "^"+t.FuzzFunc+"/"+regexp.QuoteMeta(name)+"$", "./"+filepath.ToSlash(t.HarnessDir))
	cmd.Dir = root
	cmd.Env = append(harness.GoEnv(), "CRBXFZ_CALL_TIMEOUT=10s", "CRBXFZ_HEAP_MIB=2048")
	o, _ := cmd.CombinedOutput()
	return failedRe.MatchString(string(o)), string(o), nil
}

// checkOn runs the check that fits the finding's class on another tree: the
// measured confirmation for a cost finding, a replay for everything else.
func checkOn(root string, f fzrun.Finding) (verdict string, doubling float64, reason, note string) {
	t, clean, n := prepareTarget(root, f.Target.ID)
	defer clean()
	if n != "" {
		return confirm.Failed, 0, "", n
	}
	if f.Confirm != nil {
		c := fzrun.Measure(root, t, f.Input)
		return c.Verdict, c.Doubling, c.Reason, c.Error
	}
	failed, _, err := replayOn(root, t, f.Input)
	if err != nil {
		return confirm.Failed, 0, "", err.Error()
	}
	if failed {
		return "fails", 0, "the kept input fails the same harness there", ""
	}
	return "passes", 0, "the kept input passes there", ""
}

// compare turns the two checks into a relation.
func compare(f fzrun.Finding, other string) againstOut {
	a := againstOut{Dir: other}
	if f.Input == "" {
		a.Verdict, a.Relation, a.Note = confirm.Failed, relUnknown, "no kept input to check"
		return a
	}
	a.Verdict, a.Doubling, a.Reason, a.Note = checkOn(other, f)
	here := "fails" // a finding that is not a cost finding is itself a failure of this tree
	if f.Confirm != nil {
		here = f.Confirm.Verdict
	}
	a.Relation = relationOf(here, a.Verdict)
	return a
}

// relationOf says how the result here and the result on the other tree relate.
func relationOf(here, there string) string {
	pos := func(v string) bool { return v == confirm.Confirmed || v == "fails" }
	neg := func(v string) bool { return v == confirm.NotConfirmed || v == "passes" }
	switch {
	case pos(here) && pos(there):
		return relBoth
	case pos(here) && neg(there):
		return relOnlyHere
	case neg(here) && pos(there):
		return relOnlyThere
	case neg(here) && neg(there):
		return relNeither
	}
	return relUnknown
}

// ---- newer version from the module cache ---------------------------------------

var semverRe = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.\-]+)?(\+incompatible)?$`)

type ver struct {
	s   string
	n   [3]int
	pre bool
}

func parseVer(s string) (ver, bool) {
	m := semverRe.FindStringSubmatch(s)
	if m == nil {
		return ver{}, false
	}
	v := ver{s: s, pre: m[4] != ""}
	for i := 0; i < 3; i++ {
		v.n[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

func (a ver) less(b ver) bool {
	for i := 0; i < 3; i++ {
		if a.n[i] != b.n[i] {
			return a.n[i] < b.n[i]
		}
	}
	return a.pre && !b.pre
}

// escapeModule is the module cache's spelling: capitals become "!" and the lowercase letter.
func escapeModule(m string) string {
	var b strings.Builder
	for _, r := range m {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// newestInCache returns the directory and version of the highest release of
// module in the local module cache, preferring releases over pre-releases and
// pseudo-versions.
func newestInCache(module string) (dir, version string, err error) {
	out, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		return "", "", err
	}
	cache := strings.TrimSpace(string(out))
	esc := escapeModule(module)
	matches, _ := filepath.Glob(filepath.Join(cache, esc+"@v*"))
	var vs []ver
	for _, m := range matches {
		if v, ok := parseVer(strings.TrimPrefix(filepath.Base(m), filepath.Base(esc)+"@")); ok {
			vs = append(vs, v)
		}
	}
	if len(vs) == 0 {
		return "", "", fmt.Errorf("no version of %s in the module cache %s", module, cache)
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i].less(vs[j]) })
	best := vs[len(vs)-1]
	return filepath.Join(cache, esc+"@"+best.s), best.s, nil
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		d := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(d, 0o755)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(d, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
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

// checkNewer runs the same input on the newest version of the module in the
// local module cache (no network). root is the tree the finding came from; the
// check is skipped when that tree already is the newest version.
func checkNewer(root, module string, f fzrun.Finding, lo *latestOpts) newerOut {
	dir, v, cerr := newestInCache(module)
	src, latest, notes := "module cache", "", ""
	if lo != nil {
		l, err := fetchLatest(lo.Proxy, module)
		switch {
		case err != nil:
			notes = "latest release not checked: " + err.Error()
		case cerr != nil || v != l && newerVer(l, v):
			// the cache is missing or behind the latest release: check the release itself
			if f.Input == "" {
				return newerOut{Version: l, Latest: l, Source: "proxy", Note: "no kept input to check"}
			}
			tmp, err := os.MkdirTemp("", "crbxfz-latest-")
			if err != nil {
				return newerOut{Version: l, Latest: l, Source: "proxy", Note: err.Error()}
			}
			defer os.RemoveAll(tmp)
			if err := downloadModule(lo.Proxy, module, l, tmp); err != nil {
				return newerOut{Version: l, Latest: l, Source: "proxy", Note: "download failed: " + err.Error()}
			}
			verdict, d, why, note := checkOn(tmp, f)
			out := newerOut{Version: l, Latest: l, Source: "proxy", Verdict: verdict, Doubling: d, Reason: why, Note: note}
			if cerr == nil {
				out.CacheOld = v
			}
			return out
		default:
			latest = l
		}
	}
	if cerr != nil {
		return newerOut{Note: joinNote(cerr.Error(), notes)}
	}
	if f.Input == "" {
		return newerOut{Version: v, Source: src, Latest: latest, Note: joinNote("no kept input to check", notes)}
	}
	if r, e := filepath.EvalSymlinks(dir); e == nil && r == root {
		return newerOut{Version: v, Source: src, Latest: latest, Note: joinNote("the tree under test is already this version", notes)}
	}
	tmp, err := os.MkdirTemp("", "crbxfz-newer-")
	if err != nil {
		return newerOut{Version: v, Source: src, Note: err.Error()}
	}
	defer os.RemoveAll(tmp)
	if err := copyTree(dir, tmp); err != nil {
		return newerOut{Version: v, Source: src, Note: "copy failed: " + err.Error()}
	}
	verdict, d, why, note := checkOn(tmp, f)
	return newerOut{Version: v, Source: src, Latest: latest, Verdict: verdict, Doubling: d, Reason: why, Note: joinNote(note, notes)}
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "; " + b
}

// newerVer says whether version a is newer than version b (both go module versions).
func newerVer(a, b string) bool {
	x, ok1 := parseVer(a)
	y, ok2 := parseVer(b)
	return ok1 && ok2 && y.less(x)
}

// lookupKnown asks the advisory database; failure is a note, never an error.
func lookupKnown(url, module string, f fzrun.Finding) knownOut {
	sym := f.Target.Name
	if f.Target.Recv != "" {
		sym = f.Target.Recv + "." + f.Target.Name
	}
	adv, err := known.Lookup(context.Background(), url, module, f.Target.PkgPath, sym, known.WordsFor(f.Class))
	if err != nil {
		return knownOut{Note: "lookup failed: " + err.Error()}
	}
	if len(adv) == 0 {
		return knownOut{Note: "no advisory names this package (this does not mean it is not known)"}
	}
	return knownOut{Advisories: adv}
}

// cmdConfirm measures kept inputs again without fuzzing: the same checks as
// quick, for inputs that already exist (a finding from an earlier run, an
// input kept in a corpus of earlier findings).
func cmdConfirm(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("confirm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("target", "", "id of the target (as shown by discover), required")
	input := fs.String("input", "", "a kept input file or a directory of them (go test fuzz v1 files or raw bytes), required")
	class := fs.String("class", "superlinear-cost", "class of the original finding; a cost class is measured, any other is replayed")
	against := fs.String("against", "", "also check the input on this other tree of the same module")
	newer := fs.Bool("newer", false, "also check it on the newest version of the module in the local module cache (no network)")
	latest := fs.Bool("latest", false, "with --newer: ask the Go module proxy for the latest release and check that when the cache is behind; USES THE NETWORK and sends the module path only")
	proxy := fs.String("proxy", defaultProxy, "Go module proxy used by --latest")
	knownFlag := fs.Bool("known", false, "also look the target up in OSV; USES THE NETWORK and sends the module path only")
	osvURL := fs.String("osv-url", known.DefaultURL, "OSV query endpoint used by --known")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *id == "" || *input == "" || fs.NArg() > 1 {
		fmt.Fprintln(stderr, "usage: crbx-fz confirm --target ID --input FILE|DIR [--class C] [--against DIR] [--newer] [--known] [--json] [DIR]")
		return 2
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz confirm:", err)
		return 2
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	in, err := filepath.Abs(*input)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz confirm:", err)
		return 2
	}
	res, err := discover.Scan(discover.Options{Root: root, Max: 0})
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz confirm:", err)
		return 2
	}
	t, clean, note := prepareTarget(root, *id)
	defer clean()
	if note != "" {
		fmt.Fprintln(stderr, "crbx-fz confirm:", note)
		return 2
	}
	o := fzrun.Outcome{Target: *id, Class: *class, Input: in}
	if *class == "superlinear-cost" {
		o.Confirm = fzrun.Measure(root, t, in)
	}
	f := fzrun.Analyze(t, o, res.Module)
	file, line := f.Location(root)
	q := quickFinder{Target: f.Target.ID, Class: f.Class, Rating: f.Rating.Label, File: file, Line: line, Signature: f.Signature, Internal: f.Target.Internal, Confirmation: f.Confirm}
	if *against != "" {
		o, err := filepath.Abs(*against)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz confirm:", err)
			return 2
		}
		if r, err := filepath.EvalSymlinks(o); err == nil {
			o = r
		}
		a := compare(f, o)
		q.Against = &a
	}
	if *newer {
		n := checkNewer(root, res.Module, f, latestFor(*latest, *proxy))
		q.Newer = &n
	}
	if *knownFlag {
		k := lookupKnown(*osvURL, res.Module, f)
		q.Known = &k
	}
	out := quickOut{Module: res.Module, Fuzzed: 0, Findings: []quickFinder{q}}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}
	printQuick(stdout, out, []fzrun.Finding{f})
	return 0
}

// latestFor returns the --latest options, or nil when the flag is off.
func latestFor(on bool, proxy string) *latestOpts {
	if !on {
		return nil
	}
	return &latestOpts{Proxy: proxy}
}
