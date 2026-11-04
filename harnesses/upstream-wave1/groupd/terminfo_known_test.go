package groupdwave1

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"

	"github.com/xo/terminfo"
)

// KNOWN-FINDING SKIP: terminfo-1 (xo/terminfo pin
// v0.0.0-20220910002029-abceb7e1c41e; still present in v1.3.0).
// canonicalizeAscChars walks the acsc capability in pairs and reads z[i+1]
// without a bounds check, so an odd-length acsc panics. A known, separately
// recorded finding (defect with a low security angle). The waiver is exact
// rather than a re-implemented parser: Decode runs under recover, and ONLY a
// runtime index-out-of-range whose stack is in canonicalizeAscChars is waived;
// any other panic is re-raised and fails the target. Decode's internal state
// is per call, so recovering is safe here. TestKnownFindingTerminfo1Canary
// turns red when a fixed version is pinned.
//
// waived is 0 (no panic), 'A' (terminfo-1) or 'N' (terminfo-3, below).
func decodeWaivingKnown(buf []byte) (ti *terminfo.Terminfo, err error, waived byte) {
	defer func() {
		if r := recover(); r != nil {
			if waived = classifyKnownDecodePanic(fmt.Sprint(r), string(debug.Stack())); waived != 0 && !waiversOff() {
				return
			}
			panic(r)
		}
	}()
	ti, err = terminfo.Decode(buf)
	return ti, err, 0
}

func classifyKnownDecodePanic(msg, stack string) byte {
	if strings.Contains(msg, "index out of range") && strings.Contains(stack, "terminfo.canonicalizeAscChars") {
		return 'A' // terminfo-1
	}
	// terminfo-3: a negative main-header field (a count, or the name size)
	// reaches readBytes, whose bounds check cannot catch negative n. That
	// panics only as "[:-x]" (pos+n < 0) or "[a:b]" with b < a; a slice past
	// the buffer end ("with capacity"/"with length") is a different class
	// and is re-raised.
	if strings.Contains(stack, "terminfo.(*decoder).readBytes") && negativeSliceBounds(msg) {
		return 'N' // terminfo-3
	}
	return 0
}

func negativeSliceBounds(msg string) bool {
	const p = "runtime error: slice bounds out of range ["
	i := strings.Index(msg, p)
	if i < 0 {
		return false
	}
	rest := msg[i+len(p):]
	end := strings.IndexByte(rest, ']')
	if end < 0 || end+1 != len(rest) { // nothing may follow, e.g. "with capacity"
		return false
	}
	lo, hi, ok := strings.Cut(rest[:end], ":")
	if !ok {
		return false
	}
	h, err := strconv.Atoi(hi)
	if err != nil {
		return false
	}
	if lo == "" {
		return h < 0
	}
	l, err := strconv.Atoi(lo)
	return err == nil && l >= 0 && h < l
}

// KNOWN-FINDING SKIP: terminfo-2 (same pin; FIXED in v1.3.0, stale-pin only).
// getDsVarFn indexes a 26-entry table with the character after %g / %P
// without checking it is a letter, and takes a global lock first, so a
// recovered panic would leave that lock held and hang later Printf calls.
// Hence a PRE-CHECK, not recover: skip programs containing %g or %P followed
// by a character outside A-Z/a-z ("%%" is a literal percent and skipped).
// Remove when the pin moves to v1.3.0 (TestKnownFindingTerminfo2Canary
// turns red then).
func dsVarOutOfRange(prog []byte) bool {
	for i := 0; i+2 < len(prog); i++ {
		if prog[i] != '%' {
			continue
		}
		if prog[i+1] == '%' {
			i++
			continue
		}
		if prog[i+1] == 'g' || prog[i+1] == 'P' {
			c := prog[i+2]
			if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') {
				return true
			}
		}
	}
	return false
}

// KNOWN-FINDING SKIP: terminfo-4 (informational; present in v1.3.0, logged
// 2026-11-04 from the Mac smoke run). scanFormatFn appends every character up
// to the next verb to the format string without checking that it is a flag,
// width or precision, so a '%' among them makes fmt see a further directive
// whose width digits are never bounded, and fmt pads to that width: a program
// of about a dozen bytes makes Printf allocate megabytes. (At the pinned
// version the loop also does not end at the verb, so the grown format is
// applied again at each later verb; v1.3.0 ends the loop there. The root
// cause is the same.) A new class (memory amplification,
// not a panic), waived by PRE-CHECK like terminfo-2. The check is
// deliberately simple and a little broad: skip a program that contains a run
// of widthDigitCap or more decimal digits OUTSIDE a '%{...}' integer
// constant and a quoted single-character constant. Shorter runs (width below 10^4)
// stay fuzzed, so ordinary padding is still covered.
// TestKnownFindingTerminfo4Canary turns red when the amplification stops
// reproducing.
const widthDigitCap = 5

func hugeWidthDirective(prog []byte) bool {
	run := 0
	for i := 0; i < len(prog); i++ {
		c := prog[i]
		if c == '%' && i+1 < len(prog) {
			switch prog[i+1] {
			case '{': // integer constant: skip to its closing brace
				for i += 2; i < len(prog) && prog[i] != '}'; i++ {
				}
				run = 0
				continue
			case '\'': // character constant %'x'
				i += 2
				run = 0
				continue
			}
		}
		if c >= '0' && c <= '9' {
			run++
			if run >= widthDigitCap {
				return true
			}
			continue
		}
		run = 0
	}
	return false
}

// Skip accounting, shared WAVE1_REACH file: 'A' = Decode waived
// (terminfo-1), 'N' = Decode waived (terminfo-3), 'V' = a Printf program
// skipped (terminfo-2), 'W' = a Printf program skipped (terminfo-4).
func terminfoReach(b byte) { gotenvReach(b) }

// ---- canaries: inputs live only in the private crashers path

// KNOWN-FINDING SKIP: terminfo-3 (same pin; still present in v1.3.0):
// hasInvalidCaps has no lower bound on main-header counts, so a negative
// count reaches readBytes and panics. Waived inside decodeWaivingKnown
// (same exact-site approach). Standing rule (2026-11-04): further panics of
// these known classes are waived narrowly and logged; a new class (memory
// growth, hang, non-panic bug) still stops the campaign.

func terminfoCrasher(t *testing.T, target string) []string {
	return terminfoCrasherAt(t, target, "*")
}

// terminfoCrasherAt picks the saved input in the given timestamp folder.
func terminfoCrasherAt(t *testing.T, target, ts string) []string {
	t.Helper()
	dir := os.Getenv("WAVE1_KNOWN_FINDINGS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "crashers", "upstream-wave1", "xo-terminfo-20220910002029-abceb7e1c41e")
	}
	files, _ := filepath.Glob(filepath.Join(dir, target, ts, "*"))
	if len(files) == 0 {
		t.Skipf("%s input not present under %s (private crashers path); set WAVE1_KNOWN_FINDINGS_DIR", target, dir)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n")[1:] {
		e, err := parser.ParseExpr(l)
		if err != nil {
			t.Fatal(err)
		}
		arg := e.(*ast.CallExpr).Args[0]
		sign := ""
		if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.SUB {
			sign, arg = "-", u.X
		}
		bl := arg.(*ast.BasicLit)
		if bl.Kind == token.STRING {
			v, _ := strconv.Unquote(bl.Value)
			out = append(out, v)
		} else {
			out = append(out, sign+bl.Value)
		}
	}
	return out
}

// childPanics runs mode in a child test process (the input goes through a
// file) and reports whether it panicked with an index-out-of-range in fn.
func childPanics(t *testing.T, mode, input, fn string) bool {
	return childPanicsWith(t, mode, input, "index out of range", fn)
}

func childPanicsWith(t *testing.T, mode, input, want, fn string) bool {
	f := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(f, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "WAVE1_TERMINFO_CHILD="+mode, "WAVE1_TERMINFO_INPUT="+f)
	out, err := cmd.CombinedOutput()
	return err != nil && strings.Contains(string(out), want) && strings.Contains(string(out), fn)
}

func TestKnownFindingTerminfo3Canary(t *testing.T) {
	in := terminfoCrasherAt(t, "FuzzTerminfoDecode", "20261104T061500Z")[0]
	if _, _, waived := decodeWaivingKnown([]byte(in)); waived != 'N' {
		t.Fatal("terminfo-3 input is not covered by the waiver (or no longer panics in-process)")
	}
	if !childPanicsWith(t, "decode", in, "slice bounds out of range", "readBytes") {
		t.Fatal("terminfo-3 no longer reproduces on the pinned xo/terminfo. If a fixed version is pinned, delete the terminfo-3 waiver and this canary.")
	}
}

// terminfo-3, name-size variant (Decode -> readBytes directly, terminfo.go:114
// at the pin). Same root cause, logged under the standing rule.
func TestKnownFindingTerminfo3NameSizeCanary(t *testing.T) {
	in := terminfoCrasherAt(t, "FuzzTerminfoDecode", "20261104T071000Z")[0]
	if _, _, waived := decodeWaivingKnown([]byte(in)); waived != 'N' {
		t.Fatal("terminfo-3 name-size input is not covered by the waiver (or no longer panics in-process)")
	}
	if !childPanicsWith(t, "decode", in, "slice bounds out of range", "readBytes") {
		t.Fatal("terminfo-3 name-size variant no longer reproduces on the pinned xo/terminfo. If a fixed version is pinned, delete the terminfo-3 waiver and these canaries.")
	}
}

func TestKnownFindingTerminfo1Canary(t *testing.T) {
	in := terminfoCrasherAt(t, "FuzzTerminfoDecode", "20261104T053000Z")[0]
	if _, _, waived := decodeWaivingKnown([]byte(in)); waived != 'A' {
		t.Fatal("terminfo-1 input is not covered by the waiver (or no longer panics in-process)")
	}
	if !childPanics(t, "decode", in, "canonicalizeAscChars") {
		t.Fatal("terminfo-1 no longer reproduces on the pinned xo/terminfo. If a fixed version is pinned, delete the terminfo-1 waiver and this canary.")
	}
}

func TestKnownFindingTerminfo2Canary(t *testing.T) {
	prog := terminfoCrasher(t, "FuzzTerminfoPrintf")[0]
	if !dsVarOutOfRange([]byte(prog)) {
		t.Fatal("terminfo-2 input is not covered by the dsVarOutOfRange pre-check")
	}
	if !childPanics(t, "printf", prog, "getDsVarFn") {
		t.Fatal("terminfo-2 no longer reproduces on the pinned xo/terminfo (expected once the pin moves to v1.3.0). Delete the terminfo-2 pre-check and this canary.")
	}
}

func TestKnownFindingTerminfo4Canary(t *testing.T) {
	prog := terminfoCrasherAt(t, "FuzzTerminfoPrintf", "20261104T130113Z")[0]
	if !hugeWidthDirective([]byte(prog)) {
		t.Fatal("terminfo-4 input is not covered by the hugeWidthDirective pre-check")
	}
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	_ = terminfo.Printf([]byte(prog), 1, 2, "str") // the same two calls the fuzz target makes
	_ = terminfo.Printf([]byte(prog))
	runtime.ReadMemStats(&b)
	limit := uint64(16<<20 + 8<<10*len(prog))
	got := b.TotalAlloc - a.TotalAlloc
	t.Logf("one Printf allocated %d MB (guard limit %d MB)", got>>20, limit>>20)
	if got < limit {
		t.Fatal("terminfo-4 no longer exceeds the allocation guard on the pinned xo/terminfo. If a fixed version is pinned, delete the terminfo-4 pre-check and this canary.")
	}
}

func TestHugeWidthDirectiveNarrow(t *testing.T) {
	yes := []string{"%99999d", "%:-123456s", "%p1%99999x", "%%%99999d", "%{1}%99999d", "x12345"}
	no := []string{"%9999d", "%:-9.9d", "%{99999}%d", "%{255}%p1%d", "\x1b[%i%p1%d;%p2%dH", "%'9'9999", "1234 5678", ""}
	for _, s := range yes {
		if !hugeWidthDirective([]byte(s)) {
			t.Errorf("terminfo-4 pre-check misses %q", s)
		}
	}
	for _, s := range no {
		if hugeWidthDirective([]byte(s)) {
			t.Errorf("terminfo-4 pre-check over-broad on %q", s)
		}
	}
}

func TestDsVarOutOfRangeNarrow(t *testing.T) {
	for _, s := range []string{"%gA%PA%p1%Pa%ga%d", "%%g1", "\x1b[%i%p1%d;%p2%dH", "%g"} {
		if dsVarOutOfRange([]byte(s)) {
			t.Errorf("terminfo-2 pre-check over-broad on %q", s)
		}
	}
}

// Synthetic messages/stacks only: any other panic site or shape must re-raise.
func TestKnownDecodePanicNarrow(t *testing.T) {
	rb := "github.com/xo/terminfo.(*decoder).readBytes(...)"
	ca := "github.com/xo/terminfo.canonicalizeAscChars(...)"
	cases := []struct {
		msg, stack string
		want       byte
	}{
		{"runtime error: index out of range [3] with length 3", ca, 'A'},
		{"runtime error: slice bounds out of range [:-5]", rb, 'N'},
		{"runtime error: slice bounds out of range [12:11]", rb, 'N'}, // negative name size
		{"runtime error: slice bounds out of range [:900] with capacity 10", rb, 0}, // past the end: new class
		{"runtime error: slice bounds out of range [12:900] with capacity 10", rb, 0},
		{"runtime error: slice bounds out of range [12:12]", rb, 0},
		{"runtime error: slice bounds out of range [-1:]", rb, 0},
		{"runtime error: slice bounds out of range [:-5]", "github.com/xo/terminfo.(*decoder).readStrings(...)", 0},
		{"runtime error: index out of range [3] with length 3", rb, 0},
		{"runtime error: invalid memory address or nil pointer dereference", ca, 0},
		{"runtime error: makeslice: len out of range", rb, 0},
	}
	for _, c := range cases {
		if got := classifyKnownDecodePanic(c.msg, c.stack); got != c.want {
			t.Errorf("classify(%q, %q) = %q, want %q", c.msg, c.stack, got, c.want)
		}
	}
}

// child-process mode for the canaries
func TestMain(m *testing.M) {
	if mode := os.Getenv("WAVE1_TERMINFO_CHILD"); mode != "" {
		in, _ := os.ReadFile(os.Getenv("WAVE1_TERMINFO_INPUT"))
		switch mode {
		case "decode":
			_, _ = terminfo.Decode(in)
		case "printf":
			_ = terminfo.Printf(in, 1, 2, "str")
			_ = terminfo.Printf(in)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
