package check

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/harness"
)

// SeedFailure is a fuzz target whose starting inputs (f.Add calls and
// testdata/fuzz files) already fail on the untouched code. Every fuzzing run
// of it is then red for a reason that has nothing to do with the run, and a
// real crash found later is lost among it.
type SeedFailure struct {
	Target string `json:"target"`
	Dir    string `json:"dir"`
	Cause  string `json:"cause"`           // timeout, harness, target, oracle or unknown (harness.SeedCause)
	Where  string `json:"where,omitempty"` // file.go:LINE of the first frame that is not the runtime
	Text   string `json:"text"`
}

func (s SeedFailure) String() string {
	why := map[string]string{
		harness.CauseTimeout: "the call does not return",
		harness.CauseHarness: "it breaks in the harness itself at " + s.Where,
		harness.CauseTarget:  "it breaks inside the code under test at " + s.Where,
		harness.CauseOracle:  "a check of the harness fired on it, a candidate finding",
	}[s.Cause]
	if why == "" {
		why = "reason not recognised"
	}
	return s.Dir + ": " + s.Target + " has a starting input that already fails (" + why + "): fix or remove the seed before fuzzing"
}

// Seeds runs the starting inputs of every fuzz target under root once, without
// fuzzing, and returns those that fail. It runs code: use it on a checkout you
// would run the tests of anyway.
func Seeds(root string) ([]SeedFailure, error) {
	var out []SeedFailure
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if p != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
			return filepath.SkipDir
		}
		names, err := fuzzNames(p)
		if err != nil {
			return err
		}
		for _, n := range names {
			text, err := harness.RunGo(p, 3*time.Minute, harness.GoEnv(), "test", "-count=1", "-timeout=120s", "-run", "^"+n+"$", ".")
			if err == nil {
				continue
			}
			cause, where := harness.SeedCause(text)
			out = append(out, SeedFailure{Target: n, Dir: p, Cause: cause, Where: where, Text: firstLine(text)})
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir < out[j].Dir
		}
		return out[i].Target < out[j].Target
	})
	return out, err
}

func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "panic:") || strings.HasPrefix(l, "--- FAIL") || strings.HasPrefix(l, "fatal error:") {
			return l
		}
	}
	return strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
}

// fuzzNames lists the FuzzXxx targets declared directly in dir.
func fuzzNames(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		return nil, err
	}
	var names []string
	fset := token.NewFileSet()
	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil, err
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Fuzz") && len(fn.Name.Name) > 4 && isFuzzSignature(fn) {
				names = append(names, fn.Name.Name)
			}
		}
	}
	sort.Strings(names)
	return names, nil
}
