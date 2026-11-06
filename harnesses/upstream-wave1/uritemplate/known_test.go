package uritemplatewave1

import (
	"go/ast"
	"go/parser"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/yosida95/uritemplate/v3"
)

// uritemplate-1 canary input lives only in the private crashers path.
func knownTemplate(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("WAVE1_KNOWN_FINDINGS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "crashers", "upstream-wave1", "yosida95-uritemplate-v3.0.2")
	}
	b, err := os.ReadFile(filepath.Join(dir, "uritemplate-1", "template.txt"))
	if err != nil {
		t.Skipf("uritemplate-1 input not present under %s (private crashers path); set WAVE1_KNOWN_FINDINGS_DIR", dir)
	}
	return strings.TrimSpace(string(b))
}

// canaryAllocFloor: the pinned version allocates hundreds of MB for one Match
// on the private input; a fixed matcher would allocate a few MB at most.
const canaryAllocFloor = 64 << 20

// TestKnownFindingURITemplate1Canary runs one Match in a child process (so a
// GB-scale allocation cannot disturb this process) and reports its
// TotalAlloc. Red when Match no longer amplifies: delete the skip then.
func TestKnownFindingURITemplate1Canary(t *testing.T) {
	tmpl := knownTemplate(t)
	if maxPrefix(tmpl) <= matchPrefixCap {
		t.Fatal("uritemplate-1 input is not covered by the Match skip")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "WAVE1_URITEMPLATE_CHILD="+tmpl)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child failed: %v", err)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		t.Fatalf("child output not a number")
	}
	t.Logf("one Match on the pinned version allocated %d MB", n>>20)
	if n < canaryAllocFloor {
		t.Fatal("uritemplate-1 no longer reproduces on the pinned uritemplate. If a fixed version is pinned, delete the Match skip and this canary.")
	}
}

// TestKnownFindingURITemplate1bCanary: Match is quadratic in the input length
// even without a prefix modifier. Synthetic shape, one Match in a child.
func TestKnownFindingURITemplate1bCanary(t *testing.T) {
	tmpl := "{a,b}" + strings.Repeat("x", 1600) + "{c,d}"
	if len(tmpl) <= matchLenCap {
		t.Fatal("canary template is not covered by the length waiver")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "WAVE1_URITEMPLATE_CHILD="+tmpl, "WAVE1_URITEMPLATE_URI="+strings.Repeat("x", 1600))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child failed: %v", err)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		t.Fatalf("child output not a number")
	}
	t.Logf("one Match on a 1.6 KB literal template allocated %d MB", n>>20)
	if n < canaryAllocFloor {
		t.Fatal("uritemplate-1b no longer reproduces on the pinned uritemplate. If a fixed version is pinned, delete the length waiver and this canary.")
	}
}

// DIFF canaries: the saved inputs, private path only.
func diffCanary(t *testing.T, id, ts string, want byte) {
	t.Helper()
	dir := os.Getenv("WAVE1_KNOWN_FINDINGS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "crashers", "upstream-wave1", "yosida95-uritemplate-v3.0.2")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "FuzzURITemplate", ts, "*"))
	if len(files) == 0 {
		t.Skipf("%s input not present under %s (private crashers path)", id, dir)
	}
	a := savedArgs(t, files[0])
	o, ok := run(a[0], a[1], a[2])
	if !ok {
		t.Fatalf("%s template no longer parses", id)
	}
	if check(o) != "DIFF" {
		t.Fatalf("%s no longer reproduces on the pinned uritemplate. If a fixed version is pinned, delete its DIFF waiver and this canary.", id)
	}
	if got := diffWaivedFor(a[0], o); got != want {
		t.Fatalf("%s input waived as %q, want %q", id, got, want)
	}
}

func TestKnownFindingURITemplate2Canary(t *testing.T) {
	diffCanary(t, "uritemplate-2", "20261104T090000Z", 'X')
}

func TestKnownFindingURITemplate3Canary(t *testing.T) {
	diffCanary(t, "uritemplate-3", "20261104T091500Z", 'Y')
	diffCanary(t, "uritemplate-3 (multi-byte rune)", "20261104T093000Z", 'Y')
}

func TestKnownFindingURITemplate4Canary(t *testing.T) {
	diffCanary(t, "uritemplate-4", "20261104T131150Z", 'Z')
}

func TestURITemplate4WaiverNarrow(t *testing.T) {
	reOnly := outcome{selfRegexp: true, selfMatch: true, reMatch: true, uriHasComma: true}
	for _, tm := range []string{"x://h{/seg*}", "x://h{.ext*}", "{/a,b*}"} {
		if diffWaivedFor(tm, reOnly) != 'Z' {
			t.Errorf("uritemplate-4 shape not waived for %q", tm)
		}
	}
	for _, tm := range []string{"x://h{/seg}", "x://h{.ext}", "x://h{+p*}", "x://{id*}", "x://h/{a}/*{b}", "x://h{/seg"} {
		if diffWaivedFor(tm, reOnly) == 'Z' {
			t.Errorf("uritemplate-4 waiver over-broad for %q", tm)
		}
	}
	noComma := reOnly
	noComma.uriHasComma = false
	if diffWaivedFor("x://h{/seg*}", noComma) == 'Z' {
		t.Error("waived without a ',' in the URI")
	}
	vmOnly := outcome{selfRegexp: true, selfMatch: true, vmMatch: true, uriHasComma: true}
	if diffWaivedFor("x://h{/seg*}", vmOnly) == 'Z' {
		t.Error("waived the opposite direction (Match accepts, Regexp rejects)")
	}
}

func TestDiffWaiverNarrow(t *testing.T) {
	both := outcome{selfRegexp: true, selfMatch: true}
	reOnly, vmOnly := both, both
	reOnly.reMatch = true
	vmOnly.vmMatch = true
	if diffWaived("x://{id}", reOnly) {
		t.Error("waived a DIFF in a template with no named expression")
	}
	if diffWaived("x://{?q}", vmOnly) {
		t.Error("waived the opposite direction (Match accepts, Regexp rejects)")
	}
	if !diffWaived("x://{?q}", reOnly) || !diffWaived("x://a{;p}", reOnly) || !diffWaived("x://{&k}", reOnly) {
		t.Error("named-operator over-acceptance not waived")
	}
	if diffWaived("x://?q={q}", reOnly) {
		t.Error("a literal '?' outside an expression is not a named operator")
	}
	// uritemplate-3 shape: Match-only, 1-byte URI, template accepts ""
	v3 := vmOnly
	v3.uriRunes, v3.reEmpty = 1, true
	if diffWaivedFor("{id}", v3) != 'Y' {
		t.Error("uritemplate-3 shape not waived")
	}
	if runesAsMatcherSees("é") != 1 || runesAsMatcherSees("\xff\xfe") != 2 || runesAsMatcherSees("ab") != 2 {
		t.Error("rune counting does not follow the matcher's decoding")
	}
	for _, mut := range []func(*outcome){
		func(o *outcome) { o.uriRunes = 2 },
		func(o *outcome) { o.reEmpty = false },
		func(o *outcome) { o.reMatch, o.vmMatch = true, false },
	} {
		o := v3
		mut(&o)
		if diffWaivedFor("{id}", o) == 'Y' {
			t.Errorf("uritemplate-3 waiver over-broad on %+v", o)
		}
	}
}

func savedArgs(t *testing.T, f string) []string {
	t.Helper()
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n")[1:] {
		e, err := parser.ParseExpr(l)
		if err != nil {
			t.Fatal(err)
		}
		v, err := strconv.Unquote(e.(*ast.CallExpr).Args[0].(*ast.BasicLit).Value)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func TestMaxPrefixNarrow(t *testing.T) {
	for s, want := range map[string]int{
		"x://{id}":            0,
		"x://h:8080/{id:30}":  30, // a ':' outside an expression is ignored
		"x://{a:3,b:65}{c*}":  65,
		"x://{?q:64}":         64,
		"http://a:b@h/{x}":    0,
	} {
		if got := maxPrefix(s); got != want {
			t.Errorf("maxPrefix(%q) = %d, want %d", s, got, want)
		}
	}
	if maxPrefix("x://{?q:64}") > matchPrefixCap {
		t.Error("cap 64 itself must still be checked")
	}
}

func TestMain(m *testing.M) {
	if s := os.Getenv("WAVE1_URITEMPLATE_CHILD"); s != "" {
		tmpl := uritemplate.MustNew(s)
		uri := "x://" + strings.Repeat("b", 2000)
		if u := os.Getenv("WAVE1_URITEMPLATE_URI"); u != "" {
			uri = u
		}
		_ = tmpl.Match("x://") // compile outside the measurement
		runtime.GC()
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		_ = tmpl.Match(uri)
		runtime.ReadMemStats(&b)
		os.Stdout.WriteString(strconv.FormatUint(b.TotalAlloc-a.TotalAlloc, 10) + "\n")
		os.Exit(0)
	}
	os.Exit(m.Run())
}
