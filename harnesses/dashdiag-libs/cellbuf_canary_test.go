package dashdiaglibsfuzz

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/cellbuf"
)

// The cellbuf-1 input lives only in the private crashers path
// (crashers/upstream-wave1/charmbracelet-x-cellbuf-v0.0.13-2c3ea96c31dd/
// FuzzCellbufWrapProperties/*/*, fuzz-corpus repo); WAVE1_KNOWN_FINDINGS_DIR
// overrides the directory. Without it the canary skips and says why.
func cellbuf1Input(t *testing.T) (s string, limit int, bp string) {
	return knownCellbufInput(t, "cellbuf-1", "")
}

// cellbuf-2's input lives in the cellbuf-2/ subfolder of the same directory.
func cellbuf2Input(t *testing.T) (s string, limit int, bp string) {
	return knownCellbufInput(t, "cellbuf-2", "cellbuf-2")
}

func knownCellbufInput(t *testing.T, id, sub string) (s string, limit int, bp string) {
	t.Helper()
	dir := os.Getenv("WAVE1_KNOWN_FINDINGS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "crashers", "upstream-wave1", "charmbracelet-x-cellbuf-v0.0.13-2c3ea96c31dd")
	}
	files, _ := filepath.Glob(filepath.Join(dir, sub, "FuzzCellbufWrapProperties", "*", "*"))
	if len(files) == 0 {
		t.Skipf("%s input not present under %s (private crashers path); set WAVE1_KNOWN_FINDINGS_DIR", id, filepath.Join(dir, sub))
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	val := func(i int) string {
		e, err := parser.ParseExpr(lines[i])
		if err != nil {
			t.Fatal(err)
		}
		bl := e.(*ast.CallExpr).Args[0].(*ast.BasicLit)
		if bl.Kind == token.CHAR {
			r, _, _, _ := strconv.UnquoteChar(bl.Value[1:len(bl.Value)-1], '\'')
			return strconv.Itoa(int(r))
		}
		v, _ := strconv.Unquote(bl.Value)
		return v
	}
	limitB, _ := strconv.Atoi(val(2))
	bpi, _ := strconv.Atoi(val(3))
	return val(1), 2 + limitB%78, wrapBreakpoints[bpi%len(wrapBreakpoints)]
}

// TestKnownFindingCellbuf1Canary: the recorded input must still overflow the
// limit on the PINNED cellbuf/x-ansi, and the narrow skip must cover it.
// Green = the waiver still hides a real, current finding. Red = fixed: delete
// the hasRawC1 waiver and this canary.
func TestKnownFindingCellbuf1Canary(t *testing.T) {
	s, limit, bp := cellbuf1Input(t)
	if !hasRawC1(s) {
		t.Fatal("cellbuf-1 input is not covered by the hasRawC1 waiver: the fuzz target would rediscover it")
	}
	maxW := 0
	for _, line := range strings.Split(cellbuf.Wrap(s, limit, bp), "\n") {
		if w := ansi.StringWidth(line); w > maxW {
			maxW = w
		}
	}
	if maxW <= limit {
		t.Fatalf("cellbuf-1 no longer reproduces on the pinned cellbuf/x-ansi (max width %d <= limit %d). "+
			"If a fixed version is pinned, delete the cellbuf-1 WIDTH waiver and this canary.", maxW, limit)
	}
}

// TestKnownFindingCellbuf2Canary: same contract for cellbuf-2. The recorded
// input must still overflow on the pinned cellbuf, must be covered by the
// cellbuf-2 waiver, and must NOT depend on the cellbuf-1 waiver (the two are
// independent).
func TestKnownFindingCellbuf2Canary(t *testing.T) {
	s, limit, bp := cellbuf2Input(t)
	if hasRawC1(s) {
		t.Fatal("cellbuf-2 input is covered by the cellbuf-1 waiver: the two waivers are no longer independent")
	}
	if !spaceBeforeBreakpoint(s, bp) {
		t.Fatal("cellbuf-2 input is not covered by the spaceBeforeBreakpoint waiver")
	}
	maxW := 0
	for _, line := range strings.Split(cellbuf.Wrap(s, limit, bp), "\n") {
		if w := ansi.StringWidth(line); w > maxW {
			maxW = w
		}
	}
	if maxW <= limit {
		t.Fatalf("cellbuf-2 no longer reproduces on the pinned cellbuf (max width %d <= limit %d). "+
			"If a fixed version is pinned, delete the cellbuf-2 WIDTH waiver and this canary.", maxW, limit)
	}
}

// TestKnownFindingCellbuf3Canary: the recorded cellbuf-3 input must still
// leave a broken sequence (by the harness scanner) on the pinned versions,
// and must be covered by the cellbuf-3 waiver only.
func TestKnownFindingCellbuf3Canary(t *testing.T) {
	s, limit, bp := knownCellbufInput(t, "cellbuf-3", "cellbuf-3")
	if !csiParamAfterIntermediate(s) {
		t.Fatal("cellbuf-3 input is not covered by the csiParamAfterIntermediate waiver")
	}
	if hasRawC1(s) {
		t.Fatal("cellbuf-3 input overlaps the cellbuf-1 waiver: waivers no longer independent")
	}
	_, bIn := scanEscapes(s)
	_, bOut := scanEscapes(cellbuf.Wrap(s, limit, bp))
	if bOut <= bIn {
		t.Fatalf("cellbuf-3 no longer reproduces on the pinned cellbuf/x-ansi (broken %d -> %d). "+
			"If a fixed version is pinned, delete the cellbuf-3 ESCAPES waiver and this canary.", bIn, bOut)
	}
}

// TestKnownFindingCellbuf3VariantCanary: the C0-inside-CSI variant input
// must still break a sequence on the pinned versions and be covered by
// csiContainsC0.
func TestKnownFindingCellbuf3VariantCanary(t *testing.T) {
	s, limit, bp := knownCellbufInput(t, "cellbuf-3 variant", filepath.Join("cellbuf-3", "variant-c0-in-csi"))
	if !csiContainsC0(s) {
		t.Fatal("cellbuf-3 variant input is not covered by csiContainsC0")
	}
	_, bIn := scanEscapes(s)
	_, bOut := scanEscapes(cellbuf.Wrap(s, limit, bp))
	if bOut <= bIn {
		t.Fatalf("cellbuf-3 variant no longer reproduces (broken %d -> %d); if fixed, delete csiContainsC0's waiver and this canary", bIn, bOut)
	}
}

// TestKnownFindingCellbuf3EscC0Canary: the ESC-then-C0 input must still
// break a sequence on the pinned versions and be covered by escThenC0 only.
func TestKnownFindingCellbuf3EscC0Canary(t *testing.T) {
	s, limit, bp := knownCellbufInput(t, "cellbuf-3 ESC+C0 variant", filepath.Join("cellbuf-3", "variant-esc-c0"))
	if !escThenC0(s) {
		t.Fatal("cellbuf-3 ESC+C0 input is not covered by escThenC0")
	}
	if csiParamAfterIntermediate(s) || csiContainsC0(s) || hasRawC1(s) {
		t.Fatal("cellbuf-3 ESC+C0 input overlaps another waiver: waivers no longer independent")
	}
	_, bIn := scanEscapes(s)
	_, bOut := scanEscapes(cellbuf.Wrap(s, limit, bp))
	if bOut <= bIn {
		t.Fatalf("cellbuf-3 ESC+C0 variant no longer reproduces (broken %d -> %d); if fixed, delete escThenC0's waiver and this canary", bIn, bOut)
	}
}

// TestKnownFindingCellbuf3StringC0Canary: the C0-inside-string input must
// still break a sequence on the pinned versions and be covered by
// c0InStringSeq only.
func TestKnownFindingCellbuf3StringC0Canary(t *testing.T) {
	s, limit, bp := knownCellbufInput(t, "cellbuf-3 C0-in-string variant", filepath.Join("cellbuf-3", "variant-c0-in-string"))
	if !c0InStringSeq(s) {
		t.Fatal("cellbuf-3 C0-in-string input is not covered by c0InStringSeq")
	}
	if csiParamAfterIntermediate(s) || csiContainsC0(s) || escThenC0(s) || hasRawC1(s) {
		t.Fatal("cellbuf-3 C0-in-string input overlaps another waiver: waivers no longer independent")
	}
	_, bIn := scanEscapes(s)
	_, bOut := scanEscapes(cellbuf.Wrap(s, limit, bp))
	if bOut <= bIn {
		t.Fatalf("cellbuf-3 C0-in-string variant no longer reproduces (broken %d -> %d); if fixed, delete c0InStringSeq's waiver and this canary", bIn, bOut)
	}
}

// TestC0InStringSeqNarrow: well-formed strings (OSC with BEL or ST, an
// APC with ST, a hyperlink pair), CSI and plain text are not covered.
func TestC0InStringSeqNarrow(t *testing.T) {
	for _, s := range []string{"plain\ttab", "\x1b]0;title\x07", "\x1b]8;;http://x\x07link\x1b]8;;\x07", "\x1b_Gf=24;AAAA\x1b\\", "\x1bP1$rm\x1b\\", "\x1b[1;2H", "\x1b^note\x07\t", "\x1b]"} {
		if c0InStringSeq(s) {
			t.Errorf("cellbuf-3 C0-in-string waiver over-broad on %q", s)
		}
	}
	for _, s := range []string{"\x1b^\x1a x\x07", "\x1b]0;a\x18b\x07", "x\x1bP\x01", "\x1b_a\tb"} {
		if !c0InStringSeq(s) {
			t.Errorf("cellbuf-3 C0-in-string waiver blind to %q", s)
		}
	}
}

// TestEscThenC0Narrow: only a lone ESC directly followed by a C0 control
// (not ESC) is covered; well-formed sequences, ESC at the end, ESC ESC and a
// control that is not adjacent are not.
func TestEscThenC0Narrow(t *testing.T) {
	for _, s := range []string{"plain\ttab", "\x1b[31mred\x1b[0m", "\x1b]0;t\x07", "\x1b", "ab\x1b", "\x1b\x1bX", "\x1bX\t", "\x1b[1;2H", "\x1b\x7f", "\x1b\xc2\x85"} {
		if escThenC0(s) {
			t.Errorf("cellbuf-3 ESC+C0 waiver over-broad on %q", s)
		}
	}
	for _, s := range []string{"a\x1b\t", "\x1b\x01", "x\x1b\n y", "\x1b\x1b\t"} {
		if !escThenC0(s) {
			t.Errorf("cellbuf-3 ESC+C0 waiver blind to %q", s)
		}
	}
}

// TestCSIContainsC0Narrow: well-formed CSIs, OSC and plain text with tabs
// outside any CSI are not covered.
func TestCSIContainsC0Narrow(t *testing.T) {
	for _, s := range []string{"plain\ttab", "\x1b[31mred\x1b[0m\ttab", "\x1b]0;t\x07", "\x1b[1;2H"} {
		if csiContainsC0(s) {
			t.Errorf("cellbuf-3 variant waiver over-broad on %q", s)
		}
	}
}

// TestCSIParamAfterIntermediateNarrow: only a parameter byte AFTER an
// intermediate byte, inside an unterminated-so-far CSI, triggers the waiver.
func TestCSIParamAfterIntermediateNarrow(t *testing.T) {
	for _, s := range []string{
		"plain", "\x1b[31mred\x1b[0m", "\x1b[1;2H", "\x1b[ q", "\x1b[2 q", "\x1b]0;t\x07", "x\x9by",
	} {
		if csiParamAfterIntermediate(s) {
			t.Errorf("cellbuf-3 waiver over-broad on %q", s)
		}
	}
	// Coverage of the real input is proved by TestKnownFindingCellbuf3Canary
	// (private path), so no trigger shape is kept in this file.
}

// TestSpaceBeforeBreakpointNarrow: the cellbuf-2 waiver must not cover a
// breakpoint without a preceding space, spaces without a following
// breakpoint, or a breakpoint character that is not in the active set.
func TestSpaceBeforeBreakpointNarrow(t *testing.T) {
	notCovered := []struct{ s, bps string }{
		{"plain words here", " "},
		{"a,b/c", "-,/"},
		{"word ,", ""},        // ',' not active, and not '-'
		{"trailing spaces  ", "-,/"},
		{"x\x9by", ""},        // cellbuf-1 shape, not cellbuf-2
	}
	for _, c := range notCovered {
		if spaceBeforeBreakpoint(c.s, c.bps) {
			t.Errorf("cellbuf-2 waiver over-broad on %q (breakpoints %q)", c.s, c.bps)
		}
	}
	for _, c := range []struct{ s, bps string }{{"ab  ,", "-,/"}, {"ab -", ""}} {
		if !spaceBeforeBreakpoint(c.s, c.bps) {
			t.Errorf("cellbuf-2 waiver blind to %q (breakpoints %q)", c.s, c.bps)
		}
	}
}

// TestCleanTextCoversSanitizedOutput: CONTENT must stay active for every
// DashDiag-shaped input, i.e. every sanitizeControl output is clean text.
func TestCleanTextCoversSanitizedOutput(t *testing.T) {
	for _, s := range []string{"plain", "tab\tnew\nline", "esc\x1b[31mx", "bad\xffbyte", "\u009b c1 encoded", "nul\x00x"} {
		if !cleanText(sanitizeControl(s)) {
			t.Errorf("sanitized output of %q is not clean text: CONTENT would be skipped on the DashDiag path", s)
		}
	}
}

// TestHasRawC1Narrow: the waiver must not cover inputs without a raw C1 byte.
func TestHasRawC1Narrow(t *testing.T) {
	for _, s := range []string{
		"plain ascii",
		"\u009b encoded C1 as valid UTF-8",
		"bad \xff high byte",
		"bad \xa0 latin-1 nbsp",
		"wide 漢字 😀",
		"\x1b[31mred\x1b[0m",
	} {
		if hasRawC1(s) {
			t.Errorf("waiver over-broad on %q", s)
		}
	}
	// Coverage of the real input is proved by TestKnownFindingCellbuf1Canary.
}
