// Standalone fuzz harness for dashdiag's two terminal-rendering dependencies,
// charmbracelet/lipgloss and charmbracelet/bubbletea (transitively
// rivo/uniseg for grapheme-cluster width calculation), pinned to dashdiag's
// own go.mod (v1.1.0 / v1.3.10). dashdiag prints a wide range of
// attacker-influenced text (process/comm names, cgroup scopes, hostnames,
// replayed-bundle content) through these libraries after passing it through
// its own output.SanitizeControl (internal/output/sanitize.go) — this rig
// answers three questions from that review:
//
//  1. Does lipgloss's own Style.Render() (and the grapheme-width/wrap/
//     truncate code in charmbracelet/x/ansi, which calls into
//     rivo/uniseg.FirstGraphemeCluster*) panic, hang, or otherwise misbehave
//     on adversarial UTF-8 — malformed sequences, combining marks, ZWJs,
//     overlong-looking byte runs — independent of dashdiag's own
//     sanitization?
//  2. With color/attributes off (so lipgloss itself never emits an escape
//     sequence), does ANY raw ESC (0x1B) byte from unsanitized input survive
//     a Style.Render() pass? A positive control (below) proves this check
//     actually fires when sanitization is skipped, before trusting a clean
//     result on the always-sanitized path.
//  3. Reimplements SanitizeControl inline (dashdiag's internal package isn't
//     importable across module boundaries) to fuzz it standalone: does it
//     panic on arbitrary bytes, and does its output ever still contain a
//     unicode.IsControl rune?
package dashdiaglibsfuzz

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// sanitizeControl mirrors dashdiag's internal/output/sanitize.go verbatim —
// see that file for the full rationale. Kept in sync by hand; any future
// change there should be mirrored here.
//
// UPDATED to reflect the fix for a real bug this same review found: the
// original ContainsFunc(s, unicode.IsControl) early-exit decodes s as UTF-8
// runes, so a raw byte in 0x80-0xFF that isn't valid UTF-8 (a bare C1
// control byte, or Latin-1/binary garbage) decodes to utf8.RuneError, which
// unicode.IsControl does not flag -- letting such input bypass sanitization
// entirely. Fixed (here and in dashdiag's real internal/output/sanitize.go)
// by also requiring utf8.ValidString(s) before the early exit.
func sanitizeControl(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// containsControlRune reports whether s, decoded as a sequence of Unicode
// runes (invalid byte sequences decode as utf8.RuneError, which is NOT a
// control rune), contains any unicode.IsControl rune.
func containsControlRune(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

// ---- 1. SanitizeControl standalone: never panics, always removes every
// unicode.IsControl rune, is idempotent, and never invents new control runes.

func FuzzSanitizeControl(f *testing.F) {
	f.Add("")
	f.Add("plain ascii")
	f.Add("esc\x1b[31mred\x1b[0m")
	f.Add("c1\xc2\x9bcsi") // valid UTF-8 encoding of U+009B (C1 CSI)
	f.Add("raw\x9braw")    // invalid UTF-8: a bare C1 byte, not encoded
	f.Add("bell\x07title\x1b]0;pwned\x07")
	f.Add("mixed\xffbytes\xfe")
	f.Add("combining é‍‍zwj")
	f.Add("emoji\U0001F600\U0001F3FB")
	f.Fuzz(func(t *testing.T, s string) {
		out := sanitizeControl(s)

		if containsControlRune(out) {
			t.Fatalf("sanitizeControl(%q) = %q still contains a unicode.IsControl rune", s, out)
		}
		if !utf8.ValidString(out) {
			t.Fatalf("sanitizeControl(%q) = %q is not valid UTF-8", s, out)
		}

		// Idempotent: sanitizing already-sanitized output must be a no-op.
		again := sanitizeControl(out)
		if again != out {
			t.Fatalf("sanitizeControl is not idempotent: sanitizeControl(%q) = %q, sanitizeControl(that) = %q", s, out, again)
		}
	})
}

// ---- 2. lipgloss Style.Render: never panics or hangs (fuzz's own timeout
// enforces the hang case) on adversarial UTF-8, across the geometry knobs
// (Width/Height/Border/Align) that route through charmbracelet/x/ansi's
// wrap/truncate code and therefore rivo/uniseg's grapheme-cluster scanner.

func FuzzLipglossRenderNoPanic(f *testing.F) {
	f.Add("plain", 0, 0)
	f.Add("wideあいう", 5, 3)
	f.Add("combining é́́́", 3, 2)
	f.Add("zwj\U0001F468‍\U0001F469‍\U0001F467", 2, 1)
	f.Add("\xff\xfe\xfd invalid utf8", 4, 4)
	f.Add(strings.Repeat("á", 200), 10, 10)
	f.Fuzz(func(t *testing.T, s string, width, height int) {
		// Bound width/height so a pathological huge value can't turn a real
		// bug into an OOM instead of a fast, attributable failure — fuzzing
		// wants the panic/hang, not a multi-GB allocation masking it.
		w := width % 200
		if w < 0 {
			w = -w
		}
		h := height % 200
		if h < 0 {
			h = -h
		}

		style := lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("205")).
			Border(lipgloss.NormalBorder()).
			Align(lipgloss.Center)
		if w > 0 {
			style = style.Width(w)
		}
		if h > 0 {
			style = style.Height(h)
		}

		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("lipgloss Style.Render panicked on %q (width=%d height=%d): %v", s, w, h, r)
			}
		}()
		_ = style.Render(s)
	})
}

// ---- 3. Sanitize-then-render, with lipgloss's OWN escape-code emission
// forced off (Ascii color profile, no bold/underline/color on the style) —
// isolates whether any raw ESC byte from the INPUT can survive the
// sanitize+render pipeline. A positive control (TestPositiveControl_*)
// proves this check fires when sanitization is skipped, so a clean fuzz
// result here isn't just an under-powered assertion.

func plainRenderer() *lipgloss.Renderer {
	r := lipgloss.NewRenderer(io_Discard{})
	r.SetColorProfile(termenv.Ascii)
	return r
}

// io_Discard avoids importing io just for Discard's Writer identity — any
// io.Writer works; lipgloss.NewRenderer never reads back what it wrote in
// this path (Render returns a string, doesn't write to r's writer for style
// computation), so the target doesn't matter.
type io_Discard struct{}

func (io_Discard) Write(p []byte) (int, error) { return len(p), nil }

func FuzzSanitizeThenRenderNoRawEscape(f *testing.F) {
	f.Add("esc\x1b[31mred")
	f.Add("osc\x1b]0;title\x07")
	f.Add("c1raw\x9bcsi")
	f.Add("nested\x1b\x1b[[31mm")
	f.Fuzz(func(t *testing.T, s string) {
		clean := sanitizeControl(s)
		style := lipgloss.NewStyle().Width(20).Align(lipgloss.Left)
		style = style.Renderer(plainRenderer())
		out := style.Render(clean)

		if strings.ContainsRune(out, 0x1b) {
			t.Fatalf("sanitize+render (color forced off) still emitted ESC for input %q: rendered %q", s, out)
		}
	})
}

// TestPositiveControl_RenderPassesThroughRawEscapeWithoutSanitizing proves
// FuzzSanitizeThenRenderNoRawEscape's assertion actually detects a raw ESC
// byte when one is present — i.e. that lipgloss.Render does NOT strip
// control bytes on its own, so the fuzz target above is exercising dashdiag's
// SanitizeControl call, not a no-op. Deliberately bypasses sanitizeControl.
func TestPositiveControl_RenderPassesThroughRawEscapeWithoutSanitizing(t *testing.T) {
	evil := "before\x1b[31minjected\x1b[0mafter"
	style := lipgloss.NewStyle().Width(40).Align(lipgloss.Left)
	style = style.Renderer(plainRenderer())
	out := style.Render(evil) // NOTE: no sanitizeControl call — this is the point

	if !strings.ContainsRune(out, 0x1b) {
		t.Fatalf("positive control failed: lipgloss.Render silently stripped ESC on its own (evil=%q, rendered=%q) — FuzzSanitizeThenRenderNoRawEscape would be vacuous", evil, out)
	}
}

// TestPositiveControl_SanitizeControlInvalidUTF8NotBypassed proves the fixed
// utf8.ValidString guard actually closes the bypass this review found: a raw
// byte in 0x80-0xFF that isn't valid UTF-8 must still be treated as
// "needs sanitizing", not skipped because it decodes to utf8.RuneError
// (which unicode.IsControl doesn't flag). Confirmed red against the
// pre-fix mirror before this fix landed (see fuzz-corpus PR description).
func TestPositiveControl_SanitizeControlInvalidUTF8NotBypassed(t *testing.T) {
	for _, in := range []string{"raw\x9braw", "mixed\xffbytes\xfe"} {
		if utf8.ValidString(in) {
			t.Fatalf("test input %q is unexpectedly valid UTF-8 -- fixture is broken", in)
		}
		out := sanitizeControl(in)
		if out == in {
			t.Fatalf("sanitizeControl(%q) returned the input unchanged -- invalid-UTF-8 bypass not closed", in)
		}
		if !utf8.ValidString(out) {
			t.Fatalf("sanitizeControl(%q) = %q is not valid UTF-8", in, out)
		}
	}
}

// TestPositiveControl_SanitizeControlDetectsC0AndC1 proves unicode.IsControl
// (and therefore sanitizeControl) actually recognizes both the C0 range
// (U+0000-U+001F, including ESC) and the C1 range (U+0080-U+009F) — the
// question the review explicitly asked to confirm against Go's real
// unicode.IsControl table, not assume.
func TestPositiveControl_SanitizeControlDetectsC0AndC1(t *testing.T) {
	c0 := "\x1b"    // ESC, C0
	c1valid := ""  // NEL, C1, valid UTF-8 (0xC2 0x85)
	c1valid2 := "" // CSI, C1, valid UTF-8 (0xC2 0x9b)

	for _, r := range []rune(c0 + c1valid + c1valid2) {
		if !unicode.IsControl(r) {
			t.Fatalf("unicode.IsControl(%U) = false, want true", r)
		}
	}
	if got := sanitizeControl("a" + c0 + "b" + c1valid + "c" + c1valid2 + "d"); got != "abcd" {
		t.Fatalf("sanitizeControl did not strip C0+C1 controls: got %q, want %q", got, "abcd")
	}
}

// ---- 4. bubbletea Update loop: a lightweight structural mirror of
// dashdiag's internal/tui/select.go SingleSelectModel (same cursor/options
// shape, same up/down/enter/quit handling) fed adversarial "pasted" key
// runes, per the review's lower-priority ask to sanity-check bubbletea's own
// message loop. dashdiag's real call sites (cmd/hook.go, internal/init/
// firstrun.go) only ever pass hardcoded option lists, not attacker data — so
// this targets the library's own Update dispatch, not a real dashdiag attack
// surface.
type fuzzSelectModel struct {
	cursor  int
	chosen  string
	options []string
}

func (m fuzzSelectModel) Init() tea.Cmd { return nil }

// Update is byte-for-byte the same shape as SingleSelectModel.Update in
// internal/tui/select.go, including the options[cursor] index on
// enter/space — the one line in the real model where an out-of-bounds
// cursor would panic. cursor only ever moves via bounded up/down here,
// matching how the real model reaches it (never externally settable).
func (m fuzzSelectModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.options)-1 {
				m.cursor++
			}
		case "enter", " ":
			if len(m.options) == 0 {
				return m, tea.Quit
			}
			m.chosen = m.options[m.cursor]
			return m, tea.Quit
		case "ctrl+c", "q":
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m fuzzSelectModel) View() string {
	var s strings.Builder
	for i, opt := range m.options {
		if i == m.cursor {
			s.WriteString("> ")
		}
		s.WriteString(opt + "\n")
	}
	return s.String()
}

// FuzzBubbleteaSelectUpdateNoPanic feeds a sequence of KeyMsgs built from the
// fuzzed string (each rune reinterpreted as a key-name-ish token via
// msg.String() dispatch, plus the raw runes as a literal "pasted" KeyRunes
// message) through repeated Update calls, driving the cursor through
// whatever real navigation sequence those keys imply.
func FuzzBubbleteaSelectUpdateNoPanic(f *testing.F) {
	f.Add("a")
	f.Add("\x1b[31mred\x1b[0m")
	f.Add("up down down enter")
	f.Add(strings.Repeat("k", 500))
	f.Fuzz(func(t *testing.T, pasted string) {
		options := []string{"web", "database", "kubernetes", "proxmox", "general"}
		var m tea.Model = fuzzSelectModel{options: options}

		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("bubbletea Update/View panicked on pasted=%q: %v", pasted, r)
			}
		}()

		// Drive real navigation via the space-separated tokens (up/down/k/j/
		// enter/q/ctrl+c all dispatch through msg.String() in Update).
		for _, tok := range strings.Fields(pasted) {
			m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(tok)})
			_ = m.View()
		}
		// Then the whole fuzzed string as one literal pasted-content message.
		m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(pasted), Paste: true})
		_ = m.View()
	})
}
