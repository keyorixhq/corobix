package health

import (
	"time"

	"encoding/json"
	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const costFix = "testdata/costfix"

func costFixSrc(t *testing.T) (string, []byte) {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(costFix, "lib", "a.go"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, b
}

func opsOf(ms []Mutant) []string {
	var o []string
	for _, m := range ms {
		o = append(o, m.Operator)
	}
	return o
}

func costNames(t *testing.T, fn, recv string, callees bool) []string {
	t.Helper()
	p, src := costFixSrc(t)
	ms, err := CostMutants(p, src, fn, recv, callees, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range ms {
		out = append(out, m.Operator+"@"+m.Callee)
	}
	return out
}

// The operators a function gets depend on its parameters.
func TestCostOperatorsFollowTheParameters(t *testing.T) {
	all := []string{"cost-quad-time", "cost-alloc", "cost-alloc-quad", "cost-goroutine", "cost-disk", "cost-net"}
	for _, c := range []struct {
		fn, recv string
		want     []string
	}{
		{"Scan", "", all},
		{"Name", "", all}, // the string is the second parameter
		{"Method", "T", all},
		{"Count", "", []string{"cost-goroutine", "cost-net"}},
		{"Unnamed", "", []string{"cost-goroutine", "cost-net"}}, // a blank []byte cannot be read
	} {
		p, src := costFixSrc(t)
		ms, err := CostMutants(p, src, c.fn, c.recv, false, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := opsOf(ms); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: operators %v, want %v", c.fn, got, c.want)
		}
		for _, m := range ms {
			if m.Family != FamilyCost || m.Callee != "" {
				t.Errorf("%s: %+v is not a plain cost copy", c.fn, m)
			}
		}
	}
}

func TestCostMutantsAreDeterministicAndParse(t *testing.T) {
	p, src := costFixSrc(t)
	a, _ := CostMutants(p, src, "Wrap", "", true, 0)
	b, _ := CostMutants(p, src, "Wrap", "", true, 0)
	if len(a) != len(b) || len(a) == 0 {
		t.Fatalf("%d vs %d copies", len(a), len(b))
	}
	for i := range a {
		if a[i].Name() != b[i].Name() || string(a[i].Source) != string(b[i].Source) || a[i].Callee != b[i].Callee {
			t.Fatalf("copy %d differs between runs", i)
		}
		if _, err := parser.ParseFile(token.NewFileSet(), "m.go", a[i].Source, 0); err != nil {
			t.Errorf("%s does not parse: %v", a[i].Name(), err)
		}
		if _, err := format.Source(a[i].Source); err != nil {
			t.Errorf("%s does not format: %v", a[i].Name(), err)
		}
		if string(a[i].Source) == string(src) {
			t.Errorf("%s changed nothing", a[i].Name())
		}
	}
	// Wrap itself (6 operators) then its callee Scan (6): own first, then callees.
	if len(a) != 12 || a[0].Callee != "" || a[6].Callee != "Scan" {
		t.Errorf("order: %v", costNames(t, "Wrap", "", true))
	}
	// Without callees only the target's own.
	if n := costNames(t, "Wrap", "", false); len(n) != 6 {
		t.Errorf("no callees: %v", n)
	}
	// The cap spreads over the list and keeps its first.
	c, _ := CostMutants(p, src, "Wrap", "", true, 3)
	if len(c) != 3 || c[0].Name() != a[0].Name() {
		t.Errorf("cap: %v", opsOf(c))
	}
	if _, err := CostMutants(p, src, "Nope", "", false, 0); err == nil {
		t.Error("an unknown function must be an error")
	}
}

// A cost copy touches only the start of the target and the file's header and end:
// the lines of the file do not move, so the original lines stay where they were.
func TestCostMutantKeepsLineNumbers(t *testing.T) {
	p, src := costFixSrc(t)
	ms, _ := CostMutants(p, src, "Scan", "", false, 0)
	orig := strings.Split(string(src), "\n")
	for _, m := range ms {
		got := strings.Split(string(m.Source), "\n")
		for i := range orig {
			if i == 0 || strings.HasPrefix(orig[i], "func Scan") || strings.HasPrefix(orig[i], "package ") {
				continue
			}
			if got[i] != orig[i] {
				t.Errorf("%s: line %d is %q, was %q", m.Operator, i+1, got[i], orig[i])
			}
		}
		if m.Line != 7 { // the line of `func Scan(b []byte) int {`
			t.Errorf("%s: Line = %d", m.Operator, m.Line)
		}
	}
}

// With the option off the logic copies are what they were, byte for byte, and the JSON
// of a report has no cost or family key.
func TestCostOffLeavesLogicOutputUnchanged(t *testing.T) {
	p, src := costFixSrc(t)
	logic, err := Mutants(p, src, "Scan", "", 0)
	if err != nil || len(logic) != 4 {
		t.Fatalf("%v %d", err, len(logic))
	}
	for _, m := range logic {
		if m.Family != "" {
			t.Errorf("logic copy %s has family %q", m.Name(), m.Family)
		}
	}
	rep := Report{Target: "t", Mutants: 1, Killed: 1, Results: []Outcome{{Mutant: logic[0], Verdict: Killed, Class: "panic"}}, Note: "n"}
	b, _ := json.Marshal(rep)
	for _, k := range []string{`"cost"`, `"family"`, `"by_operator"`} {
		if strings.Contains(string(b), k) {
			t.Errorf("flag-off JSON has %s: %s", k, b)
		}
	}
	// And the callee path, now built on a shared helper, still gives the same list.
	if cm, _ := CalleeMutants(p, src, "Wrap", "", 0); len(cm) != 4 || cm[0].Callee != "Scan" {
		t.Errorf("callee copies: %d", len(cm))
	}
}

func TestCostReportKeepsClassesApart(t *testing.T) {
	res := []Outcome{
		{Mutant: Mutant{Operator: "cmp-flip"}, Verdict: Killed},
		{Mutant: Mutant{Operator: OpCostNet, Family: FamilyCost}, Verdict: Survived},
		{Mutant: Mutant{Operator: OpCostDisk, Family: FamilyCost}, Verdict: Killed},
		{Mutant: Mutant{Operator: OpCostDisk, Family: FamilyCost}, Verdict: NotBuilt},
	}
	c := costReportOf(res)
	if c == nil || c.Class != "cost" || c.Mutants != 2 || c.Killed != 1 || c.Survived != 1 || c.NotBuilt != 1 {
		t.Fatalf("%+v", c)
	}
	if c.ByOperator[OpCostDisk] != (OpCount{Killed: 1, NotBuilt: 1}) || c.ByOperator[OpCostNet] != (OpCount{Survived: 1}) {
		t.Errorf("by operator: %+v", c.ByOperator)
	}
	if !strings.Contains(c.Note, "EXPECTED") {
		t.Error("the note must say a harness without cost oracles is expected to let them survive")
	}
	if costReportOf(res[:1]) != nil {
		t.Error("no cost outcome, no cost report")
	}
}

// goTestFix copies the fixture, puts src in place of lib/a.go and runs `go test` on the
// harness package pkg; it returns whether it passed.
func goTestFix(t *testing.T, src []byte, pkg string) (bool, string) {
	t.Helper()
	dir := t.TempDir()
	if err := copyTree(costFix, dir); err != nil {
		t.Fatal(err)
	}
	if src != nil {
		if err := os.WriteFile(filepath.Join(dir, "lib", "a.go"), src, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "test", "-count=1", "-timeout=120s", "./"+pkg)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	out, err := cmd.CombinedOutput()
	return err == nil, string(out)
}

func copyTree(from, to string) error {
	return filepath.Walk(from, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), b, 0o644)
	})
}

// Every cost copy of Scan compiles, returns what the original returns, and is told
// apart by a harness with a cost oracle, not by one with only a logic oracle.
// Red/green: hcost must pass on the original (control) and fail on the copy, hplain
// must pass on all of them.
func TestCostMutantsCompileAndAreKilledOnlyByCostOracles(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go test on the fixture")
	}
	p, src := costFixSrc(t)
	if ok, out := goTestFix(t, nil, "hcost"); !ok {
		t.Fatalf("control: hcost fails on the original:\n%s", out)
	}
	if ok, out := goTestFix(t, nil, "hplain"); !ok {
		t.Fatalf("control: hplain fails on the original:\n%s", out)
	}
	ms, err := CostMutants(p, src, "Scan", "", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Which operators a cost oracle of hcost must catch; net has no oracle in it.
	killed := map[string]bool{OpCostQuadTime: true, OpCostAlloc: true, OpCostAllocQuad: true, OpCostGoroutine: true, OpCostDisk: true, OpCostNet: false}
	for _, m := range ms {
		okPlain, out := goTestFix(t, m.Source, "hplain")
		if !okPlain {
			t.Errorf("%s: the harness with only a logic oracle failed (does not compile, or the result changed):\n%s", m.Operator, out)
		}
		okCost, out := goTestFix(t, m.Source, "hcost")
		if strings.Contains(out, "[build failed]") {
			t.Errorf("%s does not compile:\n%s", m.Operator, out)
			continue
		}
		if want := killed[m.Operator]; okCost == want {
			t.Errorf("%s: hcost passed=%v, want killed=%v\n%s", m.Operator, okCost, want, out)
		}
	}
}

// Every other fixture function (string parameter, method, callee, no parameter) gives
// copies that compile.
func TestCostMutantsOfAllFixtureFunctionsCompile(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go build on the fixture")
	}
	p, src := costFixSrc(t)
	for _, c := range []struct {
		fn, recv string
		callees  bool
	}{{"Name", "", false}, {"Count", "", false}, {"Unnamed", "", false}, {"Method", "T", false}, {"Wrap", "", true}} {
		ms, err := CostMutants(p, src, c.fn, c.recv, c.callees, 0)
		if err != nil || len(ms) == 0 {
			t.Fatalf("%s: %v %d", c.fn, err, len(ms))
		}
		for _, m := range ms {
			dir := t.TempDir()
			if err := copyTree(costFix, dir); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "lib", "a.go"), m.Source, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("go", "vet", "./lib")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s %s: %v\n%s\n%s", c.fn, m.Name(), err, out, m.Source)
			}
		}
	}
}

// installCostStub replaces the fuzz run: a copy that carries the goroutine operator is
// "caught", every other copy passes.
func installCostStub(t *testing.T) {
	t.Helper()
	old := fuzzOne
	t.Cleanup(func() { fuzzOne = old })
	fuzzOne = func(_ string, _ target.Target, _ time.Duration, o fzrun.Options) fzrun.Outcome {
		if o.Overlay == "" {
			return fzrun.Outcome{}
		}
		var ov map[string]map[string]string
		b, _ := os.ReadFile(o.Overlay)
		_ = json.Unmarshal(b, &ov)
		for _, changed := range ov["Replace"] {
			src, _ := os.ReadFile(changed)
			if strings.Contains(string(src), "go func() { select {} }()") {
				return fzrun.Outcome{Class: "goroutine-leak"}
			}
		}
		return fzrun.Outcome{}
	}
}

// Through RunWith: the flag off gives the logic copies only and a report without a cost
// section; on, the cost copies are counted in their own class and never in the logic
// numbers, and the logic results are the same as with the flag off.
func TestRunWithCostMutantsAreAClassOfTheirOwn(t *testing.T) {
	root, _, tg := pickModule(t, 1, 2)
	installCostStub(t)
	logf := func(string, ...interface{}) {}
	off, err := RunWith(root, tg, time.Second, 0, logf, Options{NoControl: true})
	if err != nil {
		t.Fatal(err)
	}
	if off.Cost != nil || off.Mutants == 0 {
		t.Fatalf("flag off: cost %+v, %d copies", off.Cost, off.Mutants)
	}
	for _, o := range off.Results {
		if o.Family != "" {
			t.Errorf("flag off: %s is %q", o.Name(), o.Family)
		}
	}
	on, err := RunWith(root, tg, time.Second, 0, logf, Options{NoControl: true, CostMutants: true})
	if err != nil {
		t.Fatal(err)
	}
	if on.Mutants != off.Mutants || on.Killed != off.Killed || on.Survived != off.Survived || on.NotBuilt != off.NotBuilt ||
		on.SurvivedReached != off.SurvivedReached || on.SurvivedEquivalent != off.SurvivedEquivalent || on.Note != off.Note {
		t.Errorf("flag on moved the logic numbers:\noff %+v\non  %+v", off, on)
	}
	c := on.Cost
	// Pick(x int) has no []byte or string parameter: goroutine and net only.
	if c == nil || c.Class != "cost" || c.Mutants != 2 || c.Killed != 1 || c.Survived != 1 || c.NotBuilt != 0 {
		t.Fatalf("cost = %+v", c)
	}
	if c.ByOperator[OpCostGoroutine].Killed != 1 || c.ByOperator[OpCostNet].Survived != 1 {
		t.Errorf("by operator = %+v", c.ByOperator)
	}
	if len(on.Results) != len(off.Results)+2 {
		t.Fatalf("%d results, want %d", len(on.Results), len(off.Results)+2)
	}
	// The logic results come first and equal the flag-off ones.
	for i, o := range off.Results {
		if on.Results[i].Name() != o.Name() || on.Results[i].Verdict != o.Verdict {
			t.Errorf("result %d moved: %s", i, on.Results[i].Name())
		}
	}
	for _, o := range on.Results[len(off.Results):] {
		if o.Family != FamilyCost || o.Survivor != "" || o.Reach != "" {
			t.Errorf("cost copy %s was classified as a logic survivor: %+v", o.Name(), o)
		}
	}
}
