package dashdiaglibsfuzz

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/cellbuf"
)

// TestDiagCellbufInput explains a saved FuzzCellbufWrapProperties failure
// (WAVE1_CELLBUF_INPUT=<corpus file>) by FEATURES and MEASUREMENTS only:
// it never prints the input text. Diagnostic; skipped unless the env var is
// set.
func TestDiagCellbufInput(t *testing.T) {
	p := os.Getenv("WAVE1_CELLBUF_INPUT")
	if p == "" {
		t.Skip("set WAVE1_CELLBUF_INPUT")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	arg := func(i int) string {
		e, err := parser.ParseExpr(lines[i])
		if err != nil {
			t.Fatal(err)
		}
		lit := e.(*ast.CallExpr).Args[0]
		switch l := lit.(type) {
		case *ast.BasicLit:
			if l.Kind == token.CHAR {
				r, _, _, _ := strconv.UnquoteChar(l.Value[1:len(l.Value)-1], '\'')
				return strconv.Itoa(int(r))
			}
			if l.Kind == token.STRING {
				v, _ := strconv.Unquote(l.Value)
				return v
			}
			return l.Value
		case *ast.Ident:
			return l.Name
		}
		return ""
	}
	s := arg(1)
	limitB, _ := strconv.Atoi(arg(2))
	bp, _ := strconv.Atoi(arg(3))
	sanitize := arg(4) == "true"
	limit := 2 + limitB%78
	in := s
	if sanitize {
		in = sanitizeControl(s)
	}
	out := cellbuf.Wrap(in, limit, wrapBreakpoints[bp%len(wrapBreakpoints)])

	feat := map[string]int{}
	for _, r := range in {
		switch {
		case r == 0x1b:
			feat["ESC"]++
		case r == '\t':
			feat["TAB"]++
		case r == '\n':
			feat["LF"]++
		case r == utf8.RuneError:
			feat["invalid-utf8-or-U+FFFD"]++
		case unicode.IsControl(r):
			feat["other-control"]++
		case unicode.Is(unicode.Mn, r) || r == 0x200d:
			feat["combining-or-ZWJ"]++
		case r > 0x2e80:
			feat["wide-or-astral"]++
		case r > 0x7f:
			feat["other-non-ASCII"]++
		case r == ' ':
			feat["space"]++
		default:
			feat["ascii-graphic"]++
		}
	}
	// abstract shape (character classes, not characters) for short ASCII inputs
	if utf8.ValidString(in) && len(in) <= 64 {
		bps := wrapBreakpoints[bp%len(wrapBreakpoints)] + "-"
		var shape strings.Builder
		for _, r := range in {
			switch {
			case r == ' ':
				shape.WriteByte('S')
			case strings.ContainsRune(bps, r):
				shape.WriteByte('B')
			case r < 0x80 && unicode.IsGraphic(r):
				shape.WriteByte('G')
			default:
				shape.WriteByte('?')
			}
		}
		outShape := strings.Map(func(r rune) rune {
			switch {
			case r == '\n':
				return '|'
			case r == ' ':
				return 'S'
			case strings.ContainsRune(bps, r):
				return 'B'
			case r < 0x80 && unicode.IsGraphic(r):
				return 'G'
			}
			return '?'
		}, out)
		t.Logf("shape in=%s out=%s (S=space B=breakpoint G=other graphic |=inserted newline)", shape.String(), outShape)
	}
	_, brokenIn := scanEscapes(in)
	t.Logf("sanitize=%v limit=%d breakpoints=%q inBytes=%d inWidth=%d brokenEscIn=%d features=%v",
		sanitize, limit, wrapBreakpoints[bp%len(wrapBreakpoints)], len(in), ansi.StringWidth(in), brokenIn, feat)
	// trigger isolation: same input with invalid UTF-8 replaced
	if !utf8.ValidString(in) {
		for name, repl := range map[string]string{"'?'": "?", "U+FFFD": "�"} {
			fixed := strings.ToValidUTF8(in, repl)
			o := cellbuf.Wrap(fixed, limit, wrapBreakpoints[bp%len(wrapBreakpoints)])
			maxW := 0
			for _, l := range strings.Split(o, "\n") {
				if w := ansi.StringWidth(l); w > maxW {
					maxW = w
				}
			}
			t.Logf("invalid bytes replaced by %s: lines=%d maxWidth=%d (limit %d)", name, strings.Count(o, "\n")+1, maxW, limit)
		}
	}
	// escape-sequence census by kind (introducer + terminator class only)
	census := func(label, x string) {
		kinds := map[string]int{}
		for i := 0; i < len(x); i++ {
			if x[i] != 0x1b || i+1 >= len(x) {
				if x[i] == 0x1b {
					kinds["ESC-at-end"]++
				}
				continue
			}
			k := "ESC+" + strconv.QuoteRune(rune(x[i+1]))
			if x[i+1] == ']' {
				end := strings.IndexAny(x[i:], "\x07\n")
				st := strings.Index(x[i:], "\x1b\\")
				switch {
				case end >= 0 && (st < 0 || end < st) && x[i+end] == 0x07:
					k += " term=BEL"
				case st >= 0 && (end < 0 || st < end):
					k += " term=ST"
				case end >= 0:
					k += " cut-by-LF"
				default:
					k += " unterminated"
				}
			}
			kinds[k]++
		}
		t.Logf("%s escape census: %v", label, kinds)
	}
	// where does x/ansi end the first CSI, vs a VT-style "CSI ignore" reading
	if i := strings.Index(in, "\x1b["); i >= 0 {
		p := ansi.GetParser()
		seq, w, n, _ := ansi.DecodeSequence(in[i:], 0, p)
		ansi.PutParser(p)
		classes := func(x string) string {
			var b strings.Builder
			for j := 0; j < len(x); j++ {
				c := x[j]
				switch {
				case c == 0x1b:
					b.WriteString("E")
				case c >= 0x20 && c <= 0x2f:
					b.WriteString("i") // intermediate
				case c >= 0x30 && c <= 0x3f:
					b.WriteString("p") // parameter
				case c >= 0x40 && c <= 0x7e:
					b.WriteString("F") // final
				default:
					b.WriteString("?")
				}
			}
			return b.String()
		}
		t.Logf("first CSI per x/ansi: len=%d width=%d classes=%s; remaining input classes after it=%s",
			n, w, classes(seq), classes(in[i+n:]))
	}
	census("input ", in)
	census("output", out)
	if _, bo := scanEscapes(out); bo > 0 {
		for i, line := range strings.Split(out, "\n") {
			if _, b := scanEscapes(line); b > 0 {
				t.Logf("broken sequence on output line %d of %d", i, strings.Count(out, "\n")+1)
			}
		}
	}
	for i, line := range strings.Split(out, "\n") {
		w := ansi.StringWidth(line)
		if w > limit {
			vis, br := scanEscapes(line)
			t.Logf("over-limit line %d: width=%d bytes=%d runes=%d visibleRunes=%d brokenEsc=%d hasESC=%v hasTAB=%v",
				i, w, len(line), utf8.RuneCountInString(line), utf8.RuneCountInString(vis), br,
				strings.ContainsRune(line, 0x1b), strings.ContainsRune(line, '\t'))
		}
	}
}
