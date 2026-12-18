package health

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/cover"
)

const cdFix = "testdata/calleedepth"

func cdSrc(t *testing.T, name string) (string, []byte) {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(cdFix, name))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, b
}

func cdMutants(t *testing.T, file, fn, recv string, depth int) []Mutant {
	t.Helper()
	p, src := cdSrc(t, file)
	ms, err := CalleeMutantsDepth(p, src, fn, recv, depth, 0)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

func cdSummary(ms []Mutant) []string {
	var out []string
	for _, m := range ms {
		out = append(out, fmt.Sprintf("%s/%s/d%d", m.Callee, m.Operator, m.CalleeDepth))
	}
	return out
}

// The 3-wrapper chain: nothing at depth 1 and 2, the condition of c at depth 3.
func TestCalleeDepthChain(t *testing.T) {
	p, src := cdSrc(t, "chain.go")
	if own, err := Mutants(p, src, "Target", "", 0); err != nil || len(own) != 0 {
		t.Fatalf("the target has no change of its own: %v %v", own, err)
	}
	for _, d := range []int{1, 2} {
		if ms := cdMutants(t, "chain.go", "Target", "", d); len(ms) != 0 {
			t.Errorf("depth %d: want 0 copies, got %v", d, cdSummary(ms))
		}
	}
	for _, d := range []int{3, 4} {
		ms := cdMutants(t, "chain.go", "Target", "", d)
		got := strings.Join(cdSummary(ms), " ")
		if got != "c/cond-negate/d3 c/cmp-boundary/d3" {
			t.Errorf("depth %d: %s", d, got)
		}
		for _, m := range ms {
			if m.File != p || m.Callee != "c" {
				t.Errorf("copy = %+v", m)
			}
		}
	}
	// The chain of Deep ends at depth 5: out of reach of the largest depth.
	if ms := cdMutants(t, "chain.go", "Deep", "", MaxCalleeDepth); len(ms) != 0 {
		t.Errorf("Deep at depth %d: %v", MaxCalleeDepth, cdSummary(ms))
	}
}

// A method chain uses the receiver variable of each method for its own calls.
func TestCalleeDepthMethodChain(t *testing.T) {
	if ms := cdMutants(t, "method.go", "Top", "R", 1); len(ms) != 0 {
		// helper and m1 are both direct calls but neither holds a condition.
		t.Errorf("depth 1: %v", cdSummary(ms))
	}
	ms := cdMutants(t, "method.go", "Top", "R", 2)
	if got := strings.Join(cdSummary(ms), " "); got != "R.m2/cond-negate/d2 R.m2/cmp-boundary/d2" {
		t.Errorf("depth 2: %s", got)
	}
	// helper calls r.far on a variable that is not its receiver: never followed.
	for _, d := range []int{3, 4} {
		for _, m := range cdMutants(t, "method.go", "Top", "R", d) {
			if m.Callee == "R.far" {
				t.Errorf("depth %d followed a call on a non-receiver variable", d)
			}
		}
	}
}

// Mutual recursion ends; the target is not changed through the cycle.
func TestCalleeDepthMutualRecursion(t *testing.T) {
	for _, d := range []int{1, 2, 4} {
		ms := cdMutants(t, "chain.go", "Ping", "", d)
		for _, m := range ms {
			if m.Callee != "Pong" || m.CalleeDepth != 0 {
				t.Errorf("depth %d: %+v", d, m)
			}
		}
		if len(ms) != 1 { // `==` as the whole condition: its flip is the cond-negate, one copy
			t.Errorf("depth %d: %v", d, cdSummary(ms))
		}
	}
	p, src := cdSrc(t, "chain.go")
	cs, err := calleeDeclsDepth(p, src, "Ping", "", 4)
	if err != nil || len(cs) != 1 || cs[0].name != "Pong" {
		t.Fatalf("callees of Ping: %v %v", cs, err)
	}
}

// A function reached at two depths is changed once, at the shallower one.
func TestCalleeDepthCountedOnceAtShallowest(t *testing.T) {
	p, src := cdSrc(t, "chain.go")
	for _, d := range []int{1, 2, 3} {
		cs, err := calleeDeclsDepth(p, src, "Two", "", d)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, c := range cs {
			names = append(names, fmt.Sprintf("%s@%d", c.name, c.depth))
		}
		want := "d1@1 shared@1"
		if got := strings.Join(names, " "); got != want {
			t.Errorf("depth %d: %q, want %q", d, got, want)
		}
		ms := cdMutants(t, "chain.go", "Two", "", d)
		if len(ms) != 2 {
			t.Errorf("depth %d: %v", d, cdSummary(ms))
		}
		for _, m := range ms {
			if m.CalleeDepth != 0 {
				t.Errorf("shared is a direct call, callee_depth must be omitted: %+v", m)
			}
		}
	}
}

// Breadth first: all of depth 1 before depth 2; the order inside a level is the order
// of first call.
func TestCalleeDepthBreadthFirstOrder(t *testing.T) {
	dir := t.TempDir()
	w := filepath.Join(dir, "w.go")
	body := `package p

func T(b int) int { return x(b) + y(b) }

func x(b int) int { return xx(b) }

func y(b int) int {
	if b < 1 {
		return 1
	}
	return yy(b)
}

func xx(b int) int { return xxx(b) }

func yy(b int) int {
	if b > 5 {
		return 1
	}
	return 0
}

func xxx(b int) int {
	if b == 3 {
		return 1
	}
	return 0
}
`
	if err := os.WriteFile(w, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ms, err := CalleeMutantsDepth(w, []byte(body), "T", "", 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(cdSummary(ms), " ")
	want := "y/cond-negate/d0 y/cmp-boundary/d0 yy/cond-negate/d2 yy/cmp-boundary/d2 xxx/cond-negate/d3"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestCalleeDepthRange(t *testing.T) {
	for _, n := range []int{0, -1, 5, 100} {
		if CheckCalleeDepth(n) == nil {
			t.Errorf("depth %d accepted", n)
		}
	}
	for n := 1; n <= 4; n++ {
		if err := CheckCalleeDepth(n); err != nil {
			t.Errorf("depth %d: %v", n, err)
		}
	}
	// RunWith refuses it before anything is run.
	if _, err := RunWith(t.TempDir(), pairTarget(), 0, 0, func(string, ...interface{}) {}, Options{CalleeDepth: 5}); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Errorf("RunWith depth 5: %v", err)
	}
	if _, err := RunWith(t.TempDir(), pairTarget(), 0, 0, func(string, ...interface{}) {}, Options{CalleeDepth: -2}); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Errorf("RunWith depth -2: %v", err)
	}
}

func TestCalleeDepthJSONOmittedAtFirstLevel(t *testing.T) {
	ms := cdMutants(t, "chain.go", "Two", "", 3)
	b, _ := json.Marshal(ms[0])
	if strings.Contains(string(b), "callee_depth") {
		t.Errorf("depth 1 function carries callee_depth: %s", b)
	}
	b, _ = json.Marshal(cdMutants(t, "chain.go", "Target", "", 3)[0])
	if !strings.Contains(string(b), `"callee_depth":3`) {
		t.Errorf("depth 3 function lacks callee_depth: %s", b)
	}
	b, _ = json.Marshal(Report{Target: "x"})
	if strings.Contains(string(b), "callee_depth") || strings.Contains(string(b), "no_mutants_reason") {
		t.Errorf("empty report grew fields: %s", b)
	}
}

func TestCostMutantsFollowTheDepth(t *testing.T) {
	p, src := cdSrc(t, "chain.go")
	count := func(depth int) (n, deep int) {
		ms, err := CostMutantsDepth(p, src, "Target", "", depth, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			if m.Family != FamilyCost {
				t.Fatalf("not a cost copy: %+v", m)
			}
			if m.CalleeDepth > 0 {
				deep++
			}
		}
		return len(ms), deep
	}
	n0, _ := count(0)
	n1, d1 := count(1)
	n3, d3 := count(3)
	if n0 == 0 || n1 <= n0 || n3 <= n1 || d1 != 0 || d3 == 0 {
		t.Errorf("cost copies by depth: 0:%d 1:%d (deep %d) 3:%d (deep %d)", n0, n1, d1, n3, d3)
	}
	// The old entry point is depth 0 / 1.
	a, _ := CostMutants(p, src, "Target", "", false, 0)
	b, _ := CostMutants(p, src, "Target", "", true, 0)
	if len(a) != n0 || len(b) != n1 {
		t.Errorf("CostMutants: %d %d, want %d %d", len(a), len(b), n0, n1)
	}
}

// legacyCalleeDecls is the one-level algorithm as it was before --callee-depth, kept
// verbatim as the reference for "depth 1 is byte for byte what it was".
func legacyCalleeDecls(filename string, src []byte, fn, recv string) ([]calleeDecl, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	decl := findDecl(f, fn, recv)
	if decl == nil {
		return nil, fmt.Errorf("function %s not found in %s", display(recv, fn), filename)
	}
	rv := recvVar(decl)
	type key struct{ recv, name string }
	called := map[key]bool{}
	var order []key
	add := func(k key) {
		if !called[k] && !(k.name == fn && k.recv == recv) {
			called[k] = true
			order = append(order, k)
		}
	}
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := c.Fun.(type) {
		case *ast.Ident:
			add(key{"", fun.Name})
		case *ast.SelectorExpr:
			if id, ok := fun.X.(*ast.Ident); ok && rv != "" && id.Name == rv {
				add(key{recv, fun.Sel.Name})
			}
		}
		return true
	})
	if len(order) == 0 {
		return nil, nil
	}
	dir := filepath.Dir(filename)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() && strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var out []calleeDecl
	for _, k := range order {
		for _, n := range names {
			path := filepath.Join(dir, n)
			b, pf, pfs := src, f, fset
			if path != filename {
				pfs = token.NewFileSet()
				if b, err = os.ReadFile(path); err != nil {
					continue
				}
				if pf, err = parser.ParseFile(pfs, path, b, parser.SkipObjectResolution); err != nil {
					continue
				}
			}
			d := findDecl(pf, k.name, k.recv)
			if d == nil {
				continue
			}
			out = append(out, calleeDecl{path: path, name: display(k.recv, k.name), fset: pfs, src: b, decl: d})
			break
		}
	}
	return out, nil
}

func legacyCalleeMutants(filename string, src []byte, fn, recv string) ([]Mutant, error) {
	cs, err := legacyCalleeDecls(filename, src, fn, recv)
	if err != nil {
		return nil, err
	}
	var ms []Mutant
	for _, c := range cs {
		for _, m := range mutateDecl(c.fset, c.src, c.decl) {
			m.File, m.Callee = c.path, c.name
			ms = append(ms, m)
		}
	}
	return ms, nil
}

// Depth 1 (and the old entry points) give, for every function of every fixture, the
// list the one-level code gave: same copies, same order, same bytes, no callee_depth.
func TestCalleeDepthOneIsTheOldListOnEveryFixture(t *testing.T) {
	var files []string
	for _, root := range []string{"testdata/costfix", "testdata/survclass", cdFix} {
		err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				files = append(files, p)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The fixture of TestCalleeMutantsReachWhatAWrapperCalls, written here again.
	dir := t.TempDir()
	for name, body := range map[string]string{
		"a.go": "package p\n\ntype T struct{}\n\nfunc Wrap(b []byte) int { return count(b) }\n\nfunc (t *T) Run(b []byte) bool { return t.check(b) }\n\nfunc (t *T) check(b []byte) bool {\n\tif len(b) > 2 {\n\t\treturn true\n\t}\n\treturn false\n}\n\nfunc Wrap2(b []byte) int { return Wrap2(b) }\n",
		"b.go": "package p\n\nfunc count(b []byte) int {\n\tn := 0\n\tfor i := 0; i < len(b); i++ {\n\t\tn++\n\t}\n\treturn n\n}\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	checked, withCallees := 0, 0
	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fn, recv := fd.Name.Name, recvName(fd)
			want, werr := legacyCalleeMutants(file, src, fn, recv)
			for name, got := range map[string]func() ([]Mutant, error){
				"CalleeMutants":      func() ([]Mutant, error) { return CalleeMutants(file, src, fn, recv, 0) },
				"CalleeMutantsDepth": func() ([]Mutant, error) { return CalleeMutantsDepth(file, src, fn, recv, 1, 0) },
			} {
				ms, err := got()
				if (err == nil) != (werr == nil) {
					t.Fatalf("%s %s: error %v, legacy %v", name, fn, err, werr)
				}
				if len(ms) != len(want) {
					t.Fatalf("%s %s %s: %d copies, legacy %d", name, file, fn, len(ms), len(want))
				}
				for i := range ms {
					a, b := ms[i], want[i]
					if a.Name() != b.Name() || a.File != b.File || a.Callee != b.Callee || a.Operator != b.Operator ||
						a.Line != b.Line || a.col != b.col || a.CalleeDepth != 0 || string(a.Source) != string(b.Source) {
						t.Fatalf("%s %s %s: copy %d differs: %+v vs %+v", name, file, fn, i, a, b)
					}
				}
			}
			checked++
			if len(want) > 0 {
				withCallees++
			}
			// The cost list at depth 1 equals the old call with callees=true.
			c1, _ := CostMutants(file, src, fn, recv, true, 0)
			c2, _ := CostMutantsDepth(file, src, fn, recv, 1, 0)
			if len(c1) != len(c2) {
				t.Fatalf("cost %s: %d vs %d", fn, len(c1), len(c2))
			}
		}
	}
	if checked < 20 || withCallees < 5 {
		t.Errorf("the comparison saw too little: %d functions, %d with callee copies", checked, withCallees)
	}
}

func TestNoMutantsReason(t *testing.T) {
	cases := []struct {
		callees bool
		depth   int
		cost    bool
		want    string
	}{
		{false, 1, false, "no logic operators in the target (try"},
		{true, 1, false, "no logic operators in the target and in the functions it calls directly"},
		{true, 3, false, "no logic operators in the target and in callees to depth 3"},
		{true, 2, true, "no logic operators or cost insertion points in the target and in callees to depth 2"},
	}
	for _, c := range cases {
		if got := noMutantsReason(c.callees, c.depth, c.cost); !strings.HasPrefix(got, c.want) {
			t.Errorf("%v: %q, want prefix %q", c, got, c.want)
		}
	}
	if n := noteCalleesDepth(3); !strings.Contains(n, "to depth 3") || strings.Contains(noteCallees, "depth") {
		t.Errorf("notes: %q / %q", n, noteCallees)
	}
}

// Reach is the coverage of the package, keyed by file: a copy found at depth 3 is
// labelled by the same lookup as a depth-1 copy.
func TestReachLabelsACalleeAtAnyDepth(t *testing.T) {
	p, _ := cdSrc(t, "chain.go")
	ms := cdMutants(t, "chain.go", "Target", "", 3)
	if len(ms) == 0 {
		t.Fatal("no copies")
	}
	run := func(count int) Report {
		r := Report{}
		for _, m := range ms {
			r.Results = append(r.Results, Outcome{Mutant: m, Verdict: Survived})
		}
		c := coverage{blocks: map[string][]cover.ProfileBlock{
			filepath.Base(p): {{StartLine: 1, StartCol: 1, EndLine: 100, EndCol: 1, Count: count}},
		}}
		labelReach(&r, c, "/elsewhere/target.go")
		return r
	}
	if r := run(1); r.SurvivedReached != len(ms) {
		t.Errorf("reached = %d of %d", r.SurvivedReached, len(ms))
	}
	if r := run(0); r.SurvivedNotReached != len(ms) {
		t.Errorf("not reached = %d of %d", r.SurvivedNotReached, len(ms))
	}
}
