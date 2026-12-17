package vdiff

// Focus: which functions differ between two trees of one module, and which of
// them the kept inputs reach. It is the Go port of harnesses/upstream-wave1/
// vdiff/fdiff (changed functions) and of `vdiff.py focus` (reach by coverage of
// the pinned build, mapped onto the OLD function ranges).
//
// Reach is a hint for ordering the leads, not a statement about behaviour: an
// input that reaches a changed function may behave the same in both versions,
// and an input that reaches none can still differ (a changed type, constant or
// variable is not a function). Input bytes never appear here; an input is named
// by its file name.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Kinds of a function difference.
const (
	FuncChanged = "changed"
	FuncAdded   = "added"
	FuncRemoved = "removed"
)

// Pos is a line range (1-based, inclusive) of a function in one tree.
type Pos struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// FuncDiff is one top-level func or method that differs between two trees.
// Old is the range in the first (pinned) tree, which is what a coverage profile
// of the pinned build refers to; it is nil for an added function.
type FuncDiff struct {
	Kind string `json:"kind"`
	Dir  string `json:"dir"`  // package directory relative to the module root
	File string `json:"file"` // relative to the module root (old tree for changed and removed, new for added), slash separated
	Func string `json:"func"` // Name or (Recv).Name
	Old  *Pos   `json:"old,omitempty"`
	New  *Pos   `json:"new,omitempty"`
}

// Key names the function in a report: file and function.
func (f FuncDiff) Key() string { return f.File + " " + f.Func }

type fnText struct {
	file       string
	text       string
	start, end int
}

func collectFuncs(root string) (map[string]fnText, error) {
	out := map[string]fnText{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			n := d.Name()
			if p != root && (n == "testdata" || n == "vendor" || n == ".git" || strings.HasPrefix(n, "_") || strings.HasPrefix(n, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil // an unparsable file counts as having no functions
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				var rb bytes.Buffer
				_ = format.Node(&rb, token.NewFileSet(), fd.Recv.List[0].Type)
				name = "(" + rb.String() + ")." + name
			}
			clean := *fd
			clean.Doc = nil
			// format.Node prints comments only when it is given a CommentMap or a
			// *ast.File: a bare declaration is printed without the comments of the
			// file, so comments inside the body are not part of the text either.
			var b bytes.Buffer
			if err := format.Node(&b, token.NewFileSet(), &clean); err != nil {
				continue
			}
			key := filepath.ToSlash(filepath.Dir(rel)) + "\x00" + name
			out[key] = fnText{file: rel, text: b.String(),
				start: fset.Position(fd.Pos()).Line, end: fset.Position(fd.End()).Line}
		}
		return nil
	})
	return out, err
}

// ChangedFuncs lists the functions whose gofmt-normalised text differs between
// oldDir and newDir (comments ignored), the ones only in oldDir (removed) and
// the ones only in newDir (added). Test files, testdata, vendor and hidden
// directories are not read. The result is sorted by file, then function.
func ChangedFuncs(oldDir, newDir string) ([]FuncDiff, error) {
	o, err := collectFuncs(oldDir)
	if err != nil {
		return nil, err
	}
	n, err := collectFuncs(newDir)
	if err != nil {
		return nil, err
	}
	rows := []FuncDiff{}
	for k, of := range o {
		dir, name, _ := strings.Cut(k, "\x00")
		nf, ok := n[k]
		switch {
		case !ok:
			rows = append(rows, FuncDiff{Kind: FuncRemoved, Dir: dir, File: of.file, Func: name, Old: &Pos{of.start, of.end}})
		case nf.text != of.text:
			rows = append(rows, FuncDiff{Kind: FuncChanged, Dir: dir, File: of.file, Func: name, Old: &Pos{of.start, of.end}, New: &Pos{nf.start, nf.end}})
		}
	}
	for k, nf := range n {
		if _, ok := o[k]; !ok {
			dir, name, _ := strings.Cut(k, "\x00")
			rows = append(rows, FuncDiff{Kind: FuncAdded, Dir: dir, File: nf.file, Func: name, New: &Pos{nf.start, nf.end}})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].File != rows[j].File {
			return rows[i].File < rows[j].File
		}
		return rows[i].Func < rows[j].Func
	})
	return rows, nil
}

// Block is one counted block of a Go coverage profile (lines only).
type Block struct {
	File       string // import path of the file, as the profile writes it
	Start, End int
	Count      int
}

// ParseProfile reads a Go coverage profile (`mode:` line, then
// `file:sl.sc,el.ec numStmt count`). A malformed line is an error.
func ParseProfile(r io.Reader) ([]Block, error) {
	var out []Block
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "mode:") {
			continue
		}
		bad := fmt.Errorf("coverage profile line %d is malformed", n)
		colon := strings.LastIndexByte(l, ':')
		if colon < 0 {
			return nil, bad
		}
		f := strings.Fields(l[colon+1:])
		if len(f) != 3 {
			return nil, bad
		}
		span := strings.SplitN(f[0], ",", 2)
		if len(span) != 2 {
			return nil, bad
		}
		sl, e1 := strconv.Atoi(strings.SplitN(span[0], ".", 2)[0])
		el, e2 := strconv.Atoi(strings.SplitN(span[1], ".", 2)[0])
		cnt, e3 := strconv.Atoi(f[2])
		if e1 != nil || e2 != nil || e3 != nil {
			return nil, bad
		}
		out = append(out, Block{File: l[:colon], Start: sl, End: el, Count: cnt})
	}
	return out, sc.Err()
}

// Reached returns the keys of the changed and removed functions that a counted
// block of the profile overlaps (old ranges). modPath is the module path: a
// profile names files as modPath/relative/path.go. Added functions have no old
// range and are never listed. The result is sorted.
func Reached(funcs []FuncDiff, blocks []Block, modPath string) []string {
	var out []string
	for _, f := range funcs {
		if f.Old == nil {
			continue
		}
		want := modPath + "/" + f.File
		for _, b := range blocks {
			if b.Count > 0 && b.File == want && b.Start <= f.Old.End && b.End >= f.Old.Start {
				out = append(out, f.Key())
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// FocusFunc is one changed or removed function in a report, with the number of
// kept inputs that reach it. Added functions are listed with Reach nil: the
// pinned build does not contain them.
type FocusFunc struct {
	FuncDiff
	ReachedBy *int `json:"reached_by,omitempty"` // number of inputs; nil for an added function
}

// Focus is the additive part of a Report written when focus was asked for.
type Focus struct {
	Funcs      []FocusFunc `json:"funcs"`
	Changed    int         `json:"changed"` // changed and removed functions (those with an old range)
	Reached    int         `json:"reached"` // of those, reached by at least one input
	Unmeasured int         `json:"unmeasured_inputs,omitempty"`
	// Sampled is how many inputs the coverage runs covered; Capped how many were
	// left out by the cap (--focus-max). A capped input counts as reaching nothing
	// and is NOT in Unmeasured: reached_by counts the sample only.
	Sampled int    `json:"sampled_inputs,omitempty"`
	Capped  int    `json:"capped_inputs,omitempty"`
	Note    string `json:"note,omitempty"`
}

// ApplyFocus adds the focus part to the report and puts the differences on
// inputs that reach changed functions first (more functions first, then by
// input name). reach maps an input name to the keys it reached; an input in
// unmeasured has no profile (the process ended before writing one) and counts
// as reaching nothing. The set of differences does not change, only its order
// and the added fields.
func ApplyFocus(rep *Report, funcs []FuncDiff, reach map[string][]string, unmeasured []string) {
	counts := map[string]int{}
	for _, keys := range reach {
		for _, k := range keys {
			counts[k]++
		}
	}
	fo := &Focus{Funcs: []FocusFunc{}, Unmeasured: len(unmeasured)}
	for _, f := range funcs {
		ff := FocusFunc{FuncDiff: f}
		if f.Old != nil {
			n := counts[f.Key()]
			ff.ReachedBy = &n
			fo.Changed++
			if n > 0 {
				fo.Reached++
			}
		}
		fo.Funcs = append(fo.Funcs, ff)
	}
	if len(unmeasured) > 0 {
		fo.Note = fmt.Sprintf("%d input(s) have no coverage profile (the process ended on them) and count as reaching nothing", len(unmeasured))
	}
	rep.Focus = fo
	for i := range rep.Differences {
		rep.Differences[i].Reaches = reach[rep.Differences[i].Input]
	}
	sort.SliceStable(rep.Differences, func(i, j int) bool {
		a, b := rep.Differences[i], rep.Differences[j]
		if len(a.Reaches) != len(b.Reaches) {
			return len(a.Reaches) > len(b.Reaches)
		}
		return a.Input < b.Input
	})
}

// RunCover builds the harness test of pkgRel (under root, the pinned tree) once
// with coverage of the module (modPath/...) and runs it once per input, so that
// each input has a profile of its own. It returns, per input, the keys of the
// changed functions that input reached, and the inputs that left no profile.
// testName is the name of the replay test; the inputs are those of dir/names.
// Nothing is fuzzed; the build and the runs use env (GOPROXY=off for a replay).
func RunCover(root, pkgRel, testName, modPath, dir string, names []string, env []string, funcs []FuncDiff) (reach map[string][]string, unmeasured []string, err error) {
	tmp, err := os.MkdirTemp("", "crbxfz-vdiff-cover-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(tmp)
	bin := filepath.Join(tmp, "cov.test")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "test", "-c", "-cover", "-coverpkg="+modPath+"/...", "-o", bin, "./"+filepath.ToSlash(pkgRel))
	build.Dir = root
	build.Env = env
	if b, err := build.CombinedOutput(); err != nil {
		return nil, nil, fmt.Errorf("the coverage build failed: %w\n%s", err, tail(string(b), 15))
	}
	reach = map[string][]string{}
	for _, n := range names {
		work, err := copyFiles(dir, []string{n})
		if err != nil {
			return nil, nil, err
		}
		prof := filepath.Join(tmp, "prof")
		os.Remove(prof)
		rctx, rcancel := context.WithTimeout(ctx, 2*time.Minute)
		cmd := exec.CommandContext(rctx, bin, "-test.run", "^"+testName+"$", "-test.coverprofile="+prof)
		cmd.Dir = filepath.Join(root, pkgRel)
		cmd.Env = append(append([]string(nil), env...), "CRBXFZ_INPUT="+work)
		_ = cmd.Run() // a panic or a hang is an input like any other; what matters is whether a profile exists
		rcancel()
		os.RemoveAll(work)
		f, ferr := os.Open(prof)
		if ferr != nil {
			unmeasured = append(unmeasured, n)
			continue
		}
		blocks, perr := ParseProfile(f)
		f.Close()
		if perr != nil {
			unmeasured = append(unmeasured, n)
			continue
		}
		if keys := Reached(funcs, blocks, modPath); len(keys) > 0 {
			reach[n] = keys
		}
	}
	sort.Strings(unmeasured)
	return reach, unmeasured, nil
}

// DefaultFocusMax is the default cap on the inputs one target's coverage runs
// cover (one test process per input).
const DefaultFocusMax = 200

// PickSamples chooses the inputs for the coverage runs: the inputs that differ
// first (their reach orders the report), then the others, each group by name,
// cut at max. max <= 0 or max >= len(names) cuts nothing. cut is the number of
// inputs left out.
func PickSamples(names []string, diffs []Difference, max int) (sample []string, cut int) {
	if max <= 0 || max >= len(names) {
		return append([]string(nil), names...), 0
	}
	differs := map[string]bool{}
	for _, d := range diffs {
		differs[d.Input] = true
	}
	var first, rest []string
	for _, n := range names {
		if differs[n] {
			first = append(first, n)
		} else {
			rest = append(rest, n)
		}
	}
	sort.Strings(first)
	sort.Strings(rest)
	sample = append(first, rest...)[:max]
	return sample, len(names) - max
}

// NoteCap records the sample size and, when the cap cut, how many inputs were
// left out. It needs rep.Focus (call it after ApplyFocus).
func NoteCap(rep *Report, sampled, cut int) {
	if rep.Focus == nil {
		return
	}
	rep.Focus.Sampled = sampled
	rep.Focus.Capped = cut
	if cut > 0 {
		note := fmt.Sprintf("cap: only %d of %d inputs were run for coverage (--focus-max); %d input(s) count as reaching nothing and reached_by counts the sample only", sampled, sampled+cut, cut)
		if rep.Focus.Note != "" {
			note = rep.Focus.Note + "; " + note
		}
		rep.Focus.Note = note
	}
}
