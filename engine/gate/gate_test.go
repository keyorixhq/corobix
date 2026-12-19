package gate

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// fake is the injected runner: canned outputs, no process, no generated code.
type fake struct {
	compileOut, replayOut string
	compileErr, replayErr error
	gen, human            Lines
	genErr, humanErr      error
	hum                   *Human
	humErr                error
	covers                []string // Cover calls: dir/fn
}

func (f *fake) Compile(Target) (string, error) { return f.compileOut, f.compileErr }
func (f *fake) Replay(Target) (string, error)  { return f.replayOut, f.replayErr }
func (f *fake) Human(Target) (*Human, error)   { return f.hum, f.humErr }
func (f *fake) Cover(dir, fn, _ string) (Lines, error) {
	f.covers = append(f.covers, dir+"/"+fn)
	if fn == "FuzzCrbx_Parse" {
		return f.gen, f.genErr
	}
	return f.human, f.humanErr
}

var tgt = Target{ID: "p.Parse", FuzzFunc: "FuzzCrbx_Parse", HarnessDir: ".crbx-fz/harness/p", PkgDir: "/m/p", PkgPath: "m/p", PkgName: "p",
	Name: "Parse", File: "/m/p/parse.go", Line: 10, EndLine: 20}

func lines(ks ...string) Lines {
	l := Lines{}
	for _, k := range ks {
		l[k] = true
	}
	return l
}

// panic output as go test prints it: innermost frame first.
func panicIn(file string) string {
	return `--- FAIL: FuzzCrbx_Parse/seed#0 (0.00s)
panic: runtime error: index out of range [3] with length 2 [recovered]
	panic: runtime error: index out of range [3] with length 2

goroutine 7 [running]:
testing.tRunner.func1.2({0x1, 0x2})
	/usr/local/go/src/testing/testing.go:1700 +0x1
panic({0x1, 0x2})
	/usr/local/go/src/runtime/panic.go:800 +0x1
m/p.inner(...)
	` + file + `:42 +0x10
m/p/.crbx-fz/harness/p.crbxfzCall.func2()
	/m/.crbx-fz/harness/p/crbxfz_guard_test.go:30 +0x20
m/p/.crbx-fz/harness/p.FuzzCrbx_Parse.func1(0x0)
	/m/.crbx-fz/harness/p/FuzzCrbx_Parse_test.go:15 +0x30
`
}

func TestGateVerdicts(t *testing.T) {
	gen := lines("parse.go:12", "parse.go:99")
	tests := []struct {
		name                                string
		f                                   *fake
		verdict, compile, self, reach, diff string
		errHas                              string
		covers                              int
	}{
		{"compile error", &fake{compileErr: errors.New("exit 1"), compileOut: "# m/p\n./FuzzCrbx_Parse_test.go:9:2: undefined: p.Missing\n./x_test.go:3:1: other"},
			VerdictCompileError, CompileError, Skipped, Skipped, Skipped, "FuzzCrbx_Parse_test.go:9:2: undefined: p.Missing", 0},
		{"harness fault, frame in generated file", &fake{replayErr: errors.New("exit 1"), replayOut: panicIn("/m/.crbx-fz/harness/p/FuzzCrbx_Parse_test.go")},
			VerdictHarnessFault, CompileOK, SelfFault, Skipped, DiffNA, "FuzzCrbx_Parse_test.go:42", 0},
		{"target-side panic is not a harness fault", &fake{replayErr: errors.New("exit 1"), replayOut: panicIn("/m/p/parse.go"), hum: nil},
			VerdictPass, CompileOK, SelfTargetFail, ReachPackage, DiffNA, "parse.go:42", 0},
		{"check of the harness fired (oracle)", &fake{replayErr: errors.New("exit 1"), replayOut: "panic: crbx-fz: ORACLE-MISMATCH: round trip\n\ngoroutine 7 [running]:\n"},
			VerdictPass, CompileOK, SelfTargetFail, ReachPackage, DiffNA, "ORACLE-MISMATCH", 0},
		{"timeout is unattributed, reach not shown", &fake{replayErr: errors.New("exit 1"), replayOut: "panic: crbx-fz: timeout after 5s"},
			VerdictNoReach, CompileOK, SelfUnattributed, ReachNone, DiffNA, "no frame to attribute", 0},
		{"no reach: empty profile", &fake{gen: Lines{}},
			VerdictNoReach, CompileOK, SelfOK, ReachNone, DiffNA, "no statement of the target package", 1},
		{"no reach: coverage run failed", &fake{genErr: errors.New("the coverage run of the seeds did not pass")},
			VerdictNoReach, CompileOK, SelfOK, ReachNone, DiffNA, "coverage run failed", 1},
		{"pass, function reached", &fake{gen: gen},
			VerdictPass, CompileOK, SelfOK, ReachFunction, DiffNA, "", 1},
		{"pass, package only", &fake{gen: lines("parse.go:99")},
			VerdictPass, CompileOK, SelfOK, ReachPackage, DiffNA, "", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := Gate(tgt, tc.f)
			if g.Verdict != tc.verdict || g.Compile != tc.compile || g.SelfCrash != tc.self || g.Reach != tc.reach || g.Diff != tc.diff {
				t.Fatalf("got verdict=%s A=%s B=%s C=%s D=%s, want %s %s %s %s %s", g.Verdict, g.Compile, g.SelfCrash, g.Reach, g.Diff, tc.verdict, tc.compile, tc.self, tc.reach, tc.diff)
			}
			if !strings.Contains(g.FirstError, tc.errHas) {
				t.Errorf("first error %q lacks %q", g.FirstError, tc.errHas)
			}
			if tc.verdict == VerdictCompileError && strings.Contains(g.FirstError, "x_test.go") {
				t.Errorf("only the first error line is kept: %q", g.FirstError)
			}
			if len(tc.f.covers) != tc.covers {
				t.Errorf("coverage runs %v, want %d", tc.f.covers, tc.covers)
			}
			if g.Rejected() != (tc.verdict != VerdictPass) {
				t.Errorf("Rejected() = %v for %s", g.Rejected(), g.Verdict)
			}
		})
	}
}

func TestDiffAgainstHumanHarness(t *testing.T) {
	h := &Human{Dir: "/m/p", File: "/m/p/parse_test.go", Func: "FuzzParse"}
	gen := lines("parse.go:12", "parse.go:13", "parse.go:14")
	tests := []struct {
		name              string
		f                 *fake
		diff              string
		added, same, lost int
	}{
		{"added", &fake{gen: gen, hum: h, human: lines("parse.go:12")}, DiffAdded, 2, 1, 0},
		{"same", &fake{gen: gen, hum: h, human: lines("parse.go:12", "parse.go:13", "parse.go:14")}, DiffSame, 0, 3, 0},
		{"lost", &fake{gen: gen, hum: h, human: lines("parse.go:12", "parse.go:50", "parse.go:51")}, DiffLost, 2, 1, 2},
		{"n/a, no human harness", &fake{gen: gen}, DiffNA, 0, 0, 0},
		{"unknown, human coverage fails", &fake{gen: gen, hum: h, humanErr: errors.New("fail")}, DiffUnknown, 0, 0, 0},
		{"unknown, scan fails", &fake{gen: gen, humErr: errors.New("walk")}, DiffUnknown, 0, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := Gate(tgt, tc.f)
			if g.Verdict != VerdictPass {
				t.Fatalf("D must never fail a harness: verdict %s", g.Verdict)
			}
			if g.Diff != tc.diff || g.Added != tc.added || g.Same != tc.same || g.Lost != tc.lost {
				t.Fatalf("D = %s +%d =%d -%d, want %s +%d =%d -%d", g.Diff, g.Added, g.Same, g.Lost, tc.diff, tc.added, tc.same, tc.lost)
			}
		})
	}
}

func TestDifferenceNeverRescuesARejection(t *testing.T) {
	h := &Human{Dir: "/m/p", Func: "FuzzParse"}
	g := Gate(tgt, &fake{gen: Lines{}, hum: h, human: lines("parse.go:1")})
	if g.Verdict != VerdictNoReach || g.Diff != Skipped {
		t.Fatalf("got %s / D=%s", g.Verdict, g.Diff)
	}
}

func TestResultCarriesNoSourceOrInput(t *testing.T) {
	g := Gate(tgt, &fake{gen: lines("parse.go:12"), hum: &Human{Func: "FuzzParse"}, human: lines("parse.go:13")})
	line := g.Line("p.Parse")
	if !strings.Contains(line, "diff=lost(+1 =0 -1)") || strings.Contains(line, "parse.go") {
		t.Fatalf("report line %q", line)
	}
}

func TestFirstCompileError(t *testing.T) {
	for out, want := range map[string]string{
		"# m/p\n./a_test.go:1:2: bad\n./b_test.go:3:4: worse": "./a_test.go:1:2: bad",
		"go: cannot find module":                              "go: cannot find module",
		"":                                                    "exit 2",
	} {
		if got := FirstCompileError(out, errors.New("exit 2")); got != want {
			t.Errorf("%q: got %q, want %q", out, got, want)
		}
	}
	if got := FirstCompileError(strings.Repeat("x", 1000), nil); len([]rune(got)) > 301 {
		t.Errorf("first error not clipped: %d", len(got))
	}
}

func TestCompileFailureHasNoOtherChecks(t *testing.T) {
	g := CompileFailure("generated harness does not compile: F:3: boom")
	if fmt.Sprintf("%s %s %s %s", g.Verdict, g.SelfCrash, g.Reach, g.Diff) != "compile-error skipped skipped skipped" {
		t.Fatalf("%+v", g)
	}
}
