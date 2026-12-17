// Package vdiffplan chooses which targets are worth a vdiff replay: those whose
// library is pinned BEHIND a newer version. It reads files (the module's go.mod,
// the target list, a list of newer versions, the directories of kept inputs)
// and writes nothing; the live lookup of newer versions (go list -m -u all) is
// one thin function the tests never call. No input bytes are read: a kept-input
// directory is only counted.
//
// A row of the plan says "a replay may be worth a look". The replay's own
// differences are leads for a person to read, never findings.
package vdiffplan

import (
	"bufio"
	"context"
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
	"time"

	"github.com/keyorixhq/corobix/engine/fuzzconf"
)

// Lead is printed with every JSON plan.
const Lead = "A row says a replay may be worth a look; a difference found by the replay is a lead for a person to read, not a finding."

// Kept-input states.
const (
	KeptYes     = "yes"
	KeptNo      = "no"
	KeptUnknown = "unknown" // no --inputs directory was given
)

// Row is one target worth a replay.
type Row struct {
	Target     string `json:"target"` // id in the target list
	Library    string `json:"library"`
	Pinned     string `json:"pinned"`
	Newer      string `json:"newer"`
	KeptInputs string `json:"kept_inputs"` // yes, no or unknown
	InputFiles int    `json:"input_files"` // regular files in the target's input directory
	// RunID is the id `crbx-fz discover` shows for the function under test in the
	// pinned tree (what `vdiff --target` takes). Set only by a resolved plan.
	RunID string `json:"run_id,omitempty"`
}

// Skip is a target that is not in the plan, and why.
type Skip struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// Plan is the result of Select.
type Plan struct {
	Module  string `json:"module"`
	Rows    []Row  `json:"rows"`
	Skipped []Skip `json:"skipped"`
	// Resolved is true when every row names a runnable target (RunID): the plan
	// was made with --trees.
	Resolved bool   `json:"resolved,omitempty"`
	Lead     string `json:"lead"`
}

// GoMod is what the plan needs of a go.mod.
type GoMod struct {
	Module   string
	Require  map[string]string // module path -> version
	Replaced map[string]bool   // module paths with a replace directive
}

func stripComment(l string) string {
	if i := strings.Index(l, "//"); i >= 0 {
		l = l[:i]
	}
	return strings.TrimSpace(l)
}

func unquote(s string) string {
	if u, err := strconv.Unquote(s); err == nil {
		return u
	}
	return s
}

// ParseGoMod reads the module, require and replace directives (block or
// single-line form). Nothing else is interpreted.
func ParseGoMod(r io.Reader) (GoMod, error) {
	gm := GoMod{Require: map[string]string{}, Replaced: map[string]bool{}}
	sc := bufio.NewScanner(r)
	block := ""
	for sc.Scan() {
		l := stripComment(sc.Text())
		if l == "" {
			continue
		}
		if block != "" {
			if l == ")" {
				block = ""
				continue
			}
			gm.directive(block, strings.Fields(l))
			continue
		}
		f := strings.Fields(l)
		if len(f) == 2 && f[1] == "(" {
			block = f[0]
			continue
		}
		if len(f) >= 2 {
			gm.directive(f[0], f[1:])
		}
	}
	if gm.Module == "" {
		return gm, fmt.Errorf("go.mod has no module directive")
	}
	return gm, sc.Err()
}

func (gm *GoMod) directive(kind string, f []string) {
	switch {
	case kind == "module" && len(f) >= 1:
		gm.Module = unquote(f[0])
	case kind == "require" && len(f) >= 2:
		gm.Require[unquote(f[0])] = f[1]
	case kind == "replace" && len(f) >= 1:
		gm.Replaced[unquote(f[0])] = true
	}
}

// ParseNewer reads the list of newer versions in the format of `go list -m -u
// all` (`path v1.2.3 [v1.4.0]`; a line without brackets means up to date), and
// also three-column lines `path<TAB>pinned<TAB>newer`. It returns module -> newer.
func ParseNewer(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		switch {
		case len(f) >= 3 && strings.HasPrefix(f[2], "[") && strings.Contains(f[2], "]"):
			out[f[0]] = strings.Trim(strings.SplitN(f[2], "]", 2)[0], "[]")
		case len(f) == 3 && strings.HasPrefix(f[1], "v") && strings.HasPrefix(f[2], "v"):
			out[f[0]] = f[2]
		}
	}
	return out, sc.Err()
}

type semver struct {
	n   [3]int
	pre string
}

func parseSemver(v string) (semver, bool) {
	var s semver
	if !strings.HasPrefix(v, "v") {
		return s, false
	}
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	core, pre, _ := strings.Cut(v, "-")
	s.pre = pre
	parts := strings.Split(core, ".")
	if len(parts) > 3 {
		return s, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return s, false
		}
		s.n[i] = n
	}
	return s, true
}

// Newer says whether version a is newer than version b. Both must be Go module
// versions; anything else is not newer. A pre-release is older than its release;
// two pre-releases of one version compare as text (which is right for pseudo-
// versions, whose time stamp comes first).
func Newer(a, b string) bool {
	x, ok1 := parseSemver(a)
	y, ok2 := parseSemver(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range x.n {
		if x.n[i] != y.n[i] {
			return x.n[i] > y.n[i]
		}
	}
	switch {
	case x.pre == y.pre:
		return false
	case x.pre == "":
		return true
	case y.pre == "":
		return false
	}
	return x.pre > y.pre
}

// Library finds the library a target exercises: an explicit entry of libs wins,
// otherwise the longest module of go.mod that is a path prefix of the target's
// package. "" when none.
func Library(t fuzzconf.Target, libs map[string]string, gm GoMod) string {
	if l, ok := libs[t.ID]; ok {
		return l
	}
	best := ""
	for m := range gm.Require {
		if (t.Pkg == m || strings.HasPrefix(t.Pkg, m+"/")) && len(m) > len(best) {
			best = m
		}
	}
	return best
}

// ParseLibs reads `target id<TAB>module path` lines (# comments allowed).
func ParseLibs(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) != 2 {
			return nil, fmt.Errorf("line %d: want `target id<TAB>module path`", n)
		}
		out[f[0]] = f[1]
	}
	return out, sc.Err()
}

// KeptInputs counts the regular files in inputsDir/<target id>. inputsDir ""
// means unknown. The files are not opened.
func KeptInputs(inputsDir, id string) (state string, files int) {
	if inputsDir == "" {
		return KeptUnknown, 0
	}
	es, err := os.ReadDir(filepath.Join(inputsDir, id))
	if err != nil {
		return KeptNo, 0
	}
	for _, e := range es {
		if e.Type().IsRegular() {
			files++
		}
	}
	if files == 0 {
		return KeptNo, 0
	}
	return KeptYes, files
}

// Select lists the targets whose library is pinned behind a newer version.
// newer maps a module to its newer version. The rows are sorted by target id.
func Select(ts []fuzzconf.Target, gm GoMod, newer, libs map[string]string, inputsDir string) Plan {
	p := Plan{Module: gm.Module, Rows: []Row{}, Skipped: []Skip{}, Lead: Lead}
	for _, t := range ts {
		lib := Library(t, libs, gm)
		pinned, ok := gm.Require[lib]
		switch {
		case lib == "":
			p.Skipped = append(p.Skipped, Skip{t.ID, "no library: no module of go.mod is a prefix of the package and --libs has no row"})
		case !ok:
			p.Skipped = append(p.Skipped, Skip{t.ID, "library is not required by go.mod"})
		case gm.Replaced[lib]:
			p.Skipped = append(p.Skipped, Skip{t.ID, "library is replaced in go.mod: the pinned version is not what is built"})
		case newer[lib] == "":
			p.Skipped = append(p.Skipped, Skip{t.ID, "no newer version known"})
		case !Newer(newer[lib], pinned):
			p.Skipped = append(p.Skipped, Skip{t.ID, "not behind"})
		default:
			k, n := KeptInputs(inputsDir, t.ID)
			p.Rows = append(p.Rows, Row{Target: t.ID, Library: lib, Pinned: pinned, Newer: newer[lib], KeptInputs: k, InputFiles: n})
		}
	}
	sort.Slice(p.Rows, func(i, j int) bool { return p.Rows[i].Target < p.Rows[j].Target })
	sort.Slice(p.Skipped, func(i, j int) bool { return p.Skipped[i].Target < p.Skipped[j].Target })
	return p
}

// tsvField keeps a value from breaking the row: a tab or a line break becomes a space.
func tsvField(s string) string {
	return strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(s)
}

// WriteTSV writes a header and one row per target.
func WriteTSV(w io.Writer, p Plan) {
	head := "target\tlibrary\tpinned\tnewer\tkept_inputs\tinput_files"
	if p.Resolved {
		head += "\trun_id"
	}
	fmt.Fprintln(w, head)
	for _, r := range p.Rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d", tsvField(r.Target), tsvField(r.Library), tsvField(r.Pinned), tsvField(r.Newer), r.KeptInputs, r.InputFiles)
		if p.Resolved {
			fmt.Fprintf(w, "\t%s", tsvField(r.RunID))
		}
		fmt.Fprintln(w)
	}
}

// WriteJSON writes the plan.
func WriteJSON(w io.Writer, p Plan) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(p)
}

// LiveNewer asks the go command for the newer versions (`go list -m -u all` in
// dir). It uses the network (the module proxy) unless GOPROXY says otherwise, so
// it is reached only by --live; the tests never call it.
func LiveNewer(dir string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-m", "-u", "all")
	cmd.Dir = dir
	b, err := cmd.Output()
	return string(b), err
}

const usage = "usage: crbx-fz vdiff-plan --conf targets.conf (--newer-list FILE | --newer | --live) [--module DIR] [--budget FILE] [--libs FILE] [--inputs DIR] [--trees DIR [--ids FILE]] [--json]"

// Main is `crbx-fz vdiff-plan`. Exit 0 with a plan (possibly empty), 2 on a usage
// or input error.
func Main(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vdiff-plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	conf := fs.String("conf", "", "targets.conf: <package>|<FuzzFunc>|<fuzztime> per line (read only)")
	budget := fs.String("budget", "", "optional targets.d/BUDGET.tsv")
	module := fs.String("module", ".", "checkout of the module under test (its go.mod pins the libraries)")
	newerList := fs.String("newer-list", "", "newer versions, in the format of `go list -m -u all` (or `path pinned newer` lines)")
	newerCache := fs.Bool("newer", false, "the newest release of each library in the local module cache (--trees, else GOMODCACHE) is the newer version; reads directory names only, no network")
	trees := fs.String("trees", "", "module cache layout directory (path@version): resolves every row to a runnable discover id in its pinned tree, skips rows that cannot run; with --newer it is also the cache that is searched")
	idsFile := fs.String("ids", "", "with --trees: target id<TAB>discover id rows for fuzz functions whose name does not give the function under test")
	live := fs.Bool("live", false, "ask `go list -m -u all` in --module for the newer versions; USES THE NETWORK (module proxy)")
	libs := fs.String("libs", "", "optional target id<TAB>library module path rows, for targets whose package is not under the library's path")
	inputs := fs.String("inputs", "", "optional directory with one subdirectory of kept inputs per target id (only counted, never read)")
	asJSON := fs.Bool("json", false, "JSON instead of TSV")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(msg string) int {
		fmt.Fprintln(stderr, "crbx-fz vdiff-plan:", msg)
		return 2
	}
	sources := 0
	for _, on := range []bool{*newerList != "", *live, *newerCache} {
		if on {
			sources++
		}
	}
	if *conf == "" || fs.NArg() > 0 || sources != 1 || (*idsFile != "" && *trees == "") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	ts, warns, err := fuzzconf.ReadTargets(*conf, *budget)
	for _, w := range warns {
		fmt.Fprintf(stderr, "crbx-fz vdiff-plan: warning: %s: %s\n", *conf, w)
	}
	if err != nil {
		return fail(*conf + ": " + strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	f, err := os.Open(filepath.Join(*module, "go.mod"))
	if err != nil {
		return fail(err.Error())
	}
	gm, err := ParseGoMod(f)
	f.Close()
	if err != nil {
		return fail(err.Error())
	}
	var nr io.Reader
	switch {
	case *newerCache:
		cache := *trees
		if cache == "" {
			out, err := exec.Command("go", "env", "GOMODCACHE").Output()
			if err != nil {
				return fail("go env GOMODCACHE failed: " + err.Error())
			}
			cache = strings.TrimSpace(string(out))
		}
		var sb strings.Builder
		for m, pinned := range gm.Require {
			if v := CacheNewest(cache, m); v != "" && Newer(v, pinned) {
				fmt.Fprintf(&sb, "%s\t%s\t%s\n", m, pinned, v)
			}
		}
		nr = strings.NewReader(sb.String())
	case *live:
		fmt.Fprintln(stderr, "crbx-fz vdiff-plan: asking the go command for newer versions (network, module proxy)")
		txt, err := LiveNewer(*module)
		if err != nil {
			return fail("go list -m -u all failed: " + err.Error())
		}
		nr = strings.NewReader(txt)
	default:
		nf, err := os.Open(*newerList)
		if err != nil {
			return fail(err.Error())
		}
		defer nf.Close()
		nr = nf
	}
	newer, err := ParseNewer(nr)
	if err != nil {
		return fail(err.Error())
	}
	lm := map[string]string{}
	if *libs != "" {
		lf, err := os.Open(*libs)
		if err != nil {
			return fail(err.Error())
		}
		lm, err = ParseLibs(lf)
		lf.Close()
		if err != nil {
			return fail(*libs + ": " + err.Error())
		}
	}
	p := Select(ts, gm, newer, lm, *inputs)
	if *trees != "" {
		ids := map[string]string{}
		if *idsFile != "" {
			f, err := os.Open(*idsFile)
			if err != nil {
				return fail(err.Error())
			}
			ids, err = ParseIDs(f)
			f.Close()
			if err != nil {
				return fail(*idsFile + ": " + err.Error())
			}
		}
		Resolve(&p, ts, *trees, ids, ScanTree)
	}
	if *asJSON {
		if err := WriteJSON(stdout, p); err != nil {
			return fail(err.Error())
		}
		return 0
	}
	WriteTSV(stdout, p)
	return 0
}
