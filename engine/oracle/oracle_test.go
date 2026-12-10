package oracle_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/oracle"
	"github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

// evidence is what shows, in the generated code, that a check is really there:
// every call must be reachable from the fuzz function, and message (when set)
// must be part of a failure text in the reachable code.
type evidence struct {
	calls   []string
	message string
}

// inHarness: the checks the generated harness carries. Deliberately written
// apart from the table, from the generated code.
var inHarness = map[string]evidence{
	"panic":                    {calls: []string{"crbxfzCall"}},
	"stack-overflow":           {calls: []string{"debug.SetMaxStack"}},
	"timeout":                  {calls: []string{"crbxfzWatchdog"}, message: "crbx-fz: timeout:"},
	"out-of-memory":            {calls: []string{"crbxfzWatchdog"}, message: "crbx-fz: out-of-memory guard:"},
	"allocation-limit":         {calls: []string{"crbxfzCall"}, message: "for a %d-byte input (limit"},
	"allocation-amplification": {calls: []string{"crbxfzBaseline"}, message: "(amplification:"},
	"superlinear-cost":         {calls: []string{"crbxfzCost"}, message: "crbx-fz: SUPERLINEAR: %s: input x"},
	"nesting-cost":             {calls: []string{"crbxfzNestCost"}, message: "crbx-fz: SUPERLINEAR: %s: nesting depth"},
	"round-trip":               {calls: []string{"crbxfzRoundTripFail", "crbxfzEqual"}, message: "crbx-fz: ORACLE-MISMATCH: round-trip:"},
	"sibling":                  {calls: []string{"crbxfzSiblingFail"}, message: "crbx-fz: ORACLE-MISMATCH: sibling:"},
}

// optIn: the opt-in checks the generated harness carries, found from the test
// that serves them rather than from the fuzz function (the differential does not
// run while fuzzing). entry names the generated function to start from.
var optIn = map[string]struct {
	entry func(target.Target) string
	evidence
}{
	"version-differential": {entry: harness.VdiffName, evidence: evidence{calls: []string{"crbxfzVdiff"}}},
}

// cCrash is what go test prints when C code crashes. The C-side checks are not
// in the harness: they are in how the runner builds a cgo target and in how
// triage reads the output.
const cCrash = "fatal error: unexpected signal during cgo execution\n[signal SIGSEGV: segmentation violation]\n\ngoroutine 1 [syscall]:\nruntime.cgocall(0x1, 0x2)\n"

// reachable parses every generated file of a harness directory and walks the
// calls from the fuzz function (and from init). It returns the names called and
// the string literals seen on the way. A helper that is only defined, not
// called, does not count.
func reachable(t *testing.T, dir, fuzzFunc string) (calls map[string]bool, texts []string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no generated files in %s: %v", dir, err)
	}
	funcs := map[string][]*ast.FuncDecl{}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, src, 0)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, d := range af.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Body != nil {
				funcs[fd.Name.Name] = append(funcs[fd.Name.Name], fd)
			}
		}
	}
	if len(funcs[fuzzFunc]) == 0 {
		t.Fatalf("no function %s in %s", fuzzFunc, dir)
	}
	calls = map[string]bool{}
	seen := map[string]bool{}
	queue := []string{fuzzFunc, "init"}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		for _, fd := range funcs[name] {
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					switch fn := x.Fun.(type) {
					case *ast.Ident:
						calls[fn.Name] = true
						queue = append(queue, fn.Name)
					case *ast.SelectorExpr:
						if p, ok := fn.X.(*ast.Ident); ok {
							calls[p.Name+"."+fn.Sel.Name] = true
						}
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						if s, err := strconv.Unquote(x.Value); err == nil {
							texts = append(texts, s)
						}
					}
				}
				return true
			})
		}
	}
	return calls, texts
}

func (e evidence) found(calls map[string]bool, texts []string) bool {
	for _, c := range e.calls {
		if !calls[c] {
			return false
		}
	}
	return e.message == "" || slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(s, e.message) })
}

// shapes scans a module with one package per target shape and returns the
// target of each. The cgo shape is a plain function with Cgo set by hand:
// discover's cgo detection is not what this test is about, and the test must
// not need a C compiler.
func shapes(t *testing.T) (root string, out []target.Target, names []string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod":           "module example.com/m\n\ngo 1.21\n",
		"plain/plain.go":   "package plain\n\nfunc Parse(b []byte) (int, error) { return len(b), nil }\n",
		"typed/typed.go":   "package typed\n\ntype V struct{ S string }\n\nfunc Decode(s string) (V, error) { return V{s}, nil }\n\nfunc Encode(v V) string { return v.S }\n",
		"anyp/anyp.go":     "package anyp\n\nfunc Unmarshal(b []byte, v interface{}) error { return nil }\n\nfunc Marshal(v interface{}) ([]byte, error) { return nil, nil }\n",
		"sibl/sibl.go":     "package sibl\n\nfunc Scan(b []byte) (int, error) { return len(b), nil }\n\nfunc ScanString(s string) (int, error) { return len(s), nil }\n",
		"cgopkg/cgopkg.go": "package cgopkg\n\nfunc Parse(b []byte) (int, error) { return len(b), nil }\n",
	}
	for name, src := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := discover.Scan(discover.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	pick := func(shape, pkg, pairShape string) {
		for _, tg := range res.Targets {
			got := ""
			if tg.Pair != nil {
				got = tg.Pair.Shape
			}
			if tg.PkgName == pkg && got == pairShape {
				tg.Cgo = tg.Cgo || shape == "cgo package"
				out, names = append(out, tg), append(names, shape)
				return
			}
		}
		t.Fatalf("discover found no %s target", shape)
	}
	pick("plain function", "plain", "")
	pick("typed pair", "typed", "typed")
	pick("any pair", "anyp", "any")
	pick("sibling pair", "sibl", "sibling")
	pick("cgo package", "cgopkg", "")
	return root, out, names
}

func TestTableAgreesWithGeneratedHarness(t *testing.T) {
	root, targets, names := shapes(t)
	if err := harness.Generate(root, targets, harness.Options{}); err != nil {
		t.Fatal(err)
	}
	for i, tg := range targets {
		t.Run(names[i], func(t *testing.T) {
			if tg.Status == harness.StatusRejected {
				t.Fatalf("harness rejected: %s", tg.StatusNote)
			}
			calls, texts := reachable(t, harness.Dir(root, tg), tg.FuzzFunc)
			var present []string
			for id, e := range inHarness {
				if e.found(calls, texts) {
					present = append(present, id)
				}
			}
			var wantAvailable []oracle.Available
			if tg.Cgo && triage.Classify(cCrash) == triage.ClassCFault {
				present = append(present, "c-fault")
			}
			if (run.Options{ASan: true}).UsesASan(tg) && !(run.Options{}).UsesASan(tg) {
				wantAvailable = append(wantAvailable, oracle.Available{ID: "c-sanitizer", Option: "--asan"})
			}
			for id, o := range optIn {
				calls, texts := reachable(t, harness.Dir(root, tg), o.entry(tg))
				if o.found(calls, texts) {
					wantAvailable = append(wantAvailable, oracle.Available{ID: id, Option: "vdiff"})
				}
			}

			applied, available := oracle.For(tg)
			applied = slices.Clone(applied)
			slices.Sort(applied)
			slices.Sort(present)
			if !slices.Equal(applied, present) {
				t.Errorf("the table and the engine disagree\n table applies: %v\n engine has:    %v", applied, present)
			}
			if !slices.Equal(available, wantAvailable) {
				t.Errorf("available: table %v, engine %v", available, wantAvailable)
			}
			// A failure the harness can report that no known check accounts for
			// is a check that was added without a row.
			for _, s := range texts {
				if !strings.HasPrefix(s, "crbx-fz: ") {
					continue
				}
				known := false
				for _, e := range inHarness {
					known = known || (e.message != "" && strings.Contains(s, e.message))
				}
				if !known {
					t.Errorf("the harness can fail with %q, which belongs to no oracle in the table", s)
				}
			}
		})
	}
}
