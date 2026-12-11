package fuzzconf

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/target"
)

// keyorix's fuzz target list. scripts/fuzzing/targets.conf (generated from the
// per-target files in scripts/fuzzing/targets.d/) has one target per line:
//
//	<go-package-path>|<FuzzFuncName>|<go-test-fuzztime>
//
// Lines that are empty or start with # are ignored. The optional budget file
// (targets.d/BUDGET.tsv) has one line per target file, `<pkg-slug>__<FuzzName>.conf`
// TAB `high|medium|low`; a target with no line is medium.
//
// The files are only read: nothing in them is run or expanded.

// Target is one line of the target list.
type Target struct {
	ID       string `json:"id"` // <pkg-slug>__<FuzzFunc>, the base name of its targets.d file
	Pkg      string `json:"pkg"`
	FuzzFunc string `json:"fuzz_func"`
	Timeout  string `json:"timeout"`            // go test -fuzztime text, as written
	Priority string `json:"priority,omitempty"` // high, medium or low; set only when a budget file was read
	Line     int    `json:"line"`
}

// Model maps the line to the engine's target model. Only what the file says is
// filled in: the parameters of the function and its location stay empty.
func (t Target) Model() target.Target {
	return target.Target{
		ID:       t.ID,
		PkgPath:  t.Pkg,
		Internal: target.IsInternalPath(path.Clean(t.Pkg)),
		FuzzFunc: t.FuzzFunc,
		Timeout:  t.Timeout,
	}
}

// Warning is something that was skipped or looks wrong. It names the line, never
// the content of the line.
type Warning struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

func (w Warning) String() string { return fmt.Sprintf("line %d: %s", w.Line, w.Message) }

// slug is the package part of a targets.d file name: "/" becomes "-".
func slug(pkg string) string { return strings.ReplaceAll(strings.Trim(pkg, "/"), "/", "-") }

// ParseTargets reads the target list. A line that is not three `|` separated
// fields, an empty field, a function name that is not Fuzz..., or a repeated
// package and function is an error giving its line number; all of them are
// reported, and then no targets are returned. A fuzztime that is neither a Go
// duration nor `<n>x` is a warning.
func ParseTargets(r io.Reader) ([]Target, []Warning, error) {
	var (
		out   []Target
		warns []Warning
		errs  []string
		seen  = map[string]int{}
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) != 3 {
			errs = append(errs, fmt.Sprintf("line %d: expected <package>|<FuzzFunc>|<fuzztime>", n))
			continue
		}
		pkg, fn, ft := strings.TrimSpace(f[0]), strings.TrimSpace(f[1]), strings.TrimSpace(f[2])
		switch {
		case pkg == "" || fn == "" || ft == "":
			errs = append(errs, fmt.Sprintf("line %d: an empty field", n))
			continue
		case !strings.HasPrefix(fn, "Fuzz"):
			errs = append(errs, fmt.Sprintf("line %d: the function name does not start with Fuzz", n))
			continue
		}
		id := slug(pkg) + "__" + fn
		if first, dup := seen[id]; dup {
			errs = append(errs, fmt.Sprintf("line %d: the same package and function as line %d", n, first))
			continue
		}
		seen[id] = n
		if !validFuzzTime(ft) {
			warns = append(warns, Warning{Line: n, Message: "the fuzztime is neither a duration nor <n>x"})
		}
		out = append(out, Target{ID: id, Pkg: pkg, FuzzFunc: fn, Timeout: ft, Line: n})
	}
	if err := sc.Err(); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return nil, warns, fmt.Errorf("%s", strings.Join(errs, "\n"))
	}
	return out, warns, nil
}

func validFuzzTime(s string) bool {
	if strings.HasSuffix(s, "x") {
		s = strings.TrimSuffix(s, "x")
		if s == "" {
			return false
		}
		for _, r := range s {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	_, err := time.ParseDuration(s)
	return err == nil
}

// ApplyBudget sets Priority from a budget file (see above). A line for a target
// that is not in the list, or a priority that is not high, medium or low, is a
// warning; a target with no line is medium.
func ApplyBudget(ts []Target, r io.Reader) ([]Warning, error) {
	byID := map[string]int{}
	for i, t := range ts {
		byID[t.ID] = i
		ts[i].Priority = "medium"
	}
	var warns []Warning
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			warns = append(warns, Warning{Line: n, Message: "expected <target file> TAB <priority>"})
			continue
		}
		id := strings.TrimSuffix(f[0], ".conf")
		i, ok := byID[id]
		switch {
		case !ok:
			warns = append(warns, Warning{Line: n, Message: "a target that is not in the list"})
		case f[1] != "high" && f[1] != "medium" && f[1] != "low":
			warns = append(warns, Warning{Line: n, Message: "the priority is not high, medium or low"})
		default:
			ts[i].Priority = f[1]
		}
	}
	return warns, sc.Err()
}

// ReadTargets parses the target list at path. If budget is not empty it is read
// too. The files are only opened for reading.
func ReadTargets(path, budget string) ([]Target, []Warning, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	ts, warns, err := ParseTargets(f)
	if err != nil || budget == "" {
		return ts, warns, err
	}
	b, err := os.Open(budget)
	if err != nil {
		return nil, warns, err
	}
	defer b.Close()
	bw, err := ApplyBudget(ts, b)
	return ts, append(warns, bw...), err
}

// Targets loads the target list at path as engine targets. Warnings are
// dropped; use ReadTargets to see them.
func Targets(path string) ([]target.Target, error) {
	ts, _, err := ReadTargets(path, "")
	if err != nil {
		return nil, err
	}
	out := make([]target.Target, 0, len(ts))
	for _, t := range ts {
		out = append(out, t.Model())
	}
	return out, nil
}
