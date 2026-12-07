// Targeted (non-fuzz) tests answering the specific architectural questions
// about keyorix's precis-based identity normalization (internal/identity.go):
// confusable/homograph collision scope, case-folding locale behavior, and
// bidi/invisible-character handling. These are deterministic classification
// tests, not fuzz targets — the interesting fact is WHAT HAPPENS for each
// known pair, not whether a random search finds one.
//
// All non-ASCII code points are written as \uXXXX escapes rather than
// literal bytes, so the exact rune under test is unambiguous from source.
package libsfuzz

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestConfusablePairs classifies, for each well-known visually-confusable
// pair, whether keyorix's foldedProfile normalizes them to the SAME value
// (a real collision under keyorix's actual pipeline) or leaves them
// distinct. This is a DATA POINT test: every outcome is logged, and the
// test does not fail on a "collision found" result, because precis's
// documented scope (RFC 8264 PRECIS framework: character-repertoire
// restriction + case/width/normalization folding) is NOT a homograph/
// confusables defense (that is Unicode Technical Standard #39's separate
// "skeleton" algorithm, which precis does not implement and keyorix does
// not call anywhere in this pipeline). The test fails only if a pair
// produces an error unexpectedly (e.g. underlying panics), so a maintainer
// reading `go test -v -run TestConfusablePairs` sees the real answer.
func TestConfusablePairs(t *testing.T) {
	type pair struct {
		name string
		a, b string
	}
	pairs := []pair{
		{"admin: Latin a vs Cyrillic а", "admin", "аdmin"},
		{"paypal: Latin p/a vs Cyrillic р/а", "paypal", "раypal"},
		{"root: Latin o vs Cyrillic о", "root", "roоt"},
		{"exec: Latin c vs Cyrillic с", "exec", "exeс"},
		{"flexadmin: Latin x vs Cyrillic х", "flexadmin", "fleхadmin"},
		{"ADMIN uppercase: Latin A vs Cyrillic А", "ADMIN", "АDMIN"},
		{"identical control (no substitution)", "alice", "alice"},
	}

	for _, p := range pairs {
		fa, erra := foldedProfile.String(p.a)
		fb, errb := foldedProfile.String(p.b)
		if erra != nil || errb != nil {
			t.Fatalf("%s: unexpected profile error: erra=%v errb=%v", p.name, erra, errb)
		}
		collide := fa == fb
		t.Logf("CONFUSABLE-DATAPOINT %-55s a=%q -> %q | b=%q -> %q | collide=%v",
			p.name, p.a, fa, p.b, fb, collide)
	}
}

// TestTurkishDotlessI checks whether keyorix's LowerCase() case-folding
// (precis.LowerCase() = golang.org/x/text/cases.Lower(language.Und, ...),
// confirmed by reading golang.org/x/text@v0.42.0/secure/precis/options.go)
// is locale-independent, and whether that produces a canonical-form split
// for the classic Turkish dotless-i family that a human would consider "the
// same identifier".
func TestTurkishDotlessI(t *testing.T) {
	type entry struct {
		name string
		in   string
	}
	inputs := []entry{
		{"ASCII-I (U+0049)", "I"},
		{"ASCII-i (U+0069)", "i"},
		{"dotted-capital-I (U+0130)", "İ"},
		{"dotless-lowercase-i (U+0131)", "ı"},
		{"Istanbul-ASCII-I", "Istanbul"},
		{"Istanbul-dotted-capital", "İstanbul"},
		{"istanbul-lowercase", "istanbul"},
	}
	results := map[string]string{}
	for _, e := range inputs {
		out, err := foldedProfile.String(e.in)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", e.name, err)
		}
		results[e.name] = out
		t.Logf("TURKISH-DATAPOINT %-32s input=%q -> folded=%q (%d runes)", e.name, e.in, out, len([]rune(out)))
	}

	// The locale-independent-folding claim, stated as a checkable fact:
	// "Istanbul" spelled with a dotted capital I (U+0130) and "istanbul"
	// are the same word to a Turkish reader, but language.Und (root
	// locale) case-folding maps U+0130 to "i" plus a COMBINING DOT ABOVE
	// (U+0307), not to plain "i" — so they must NOT collide under this
	// pipeline. If x/text ever changes this behavior, this assertion will
	// fail loudly rather than silently drifting.
	dotted := results["Istanbul-dotted-capital"]
	plain := results["istanbul-lowercase"]
	if dotted == plain {
		t.Errorf("UNEXPECTED: locale-independent fold made %q collide with %q (was expected to stay distinct: U+0130 folds to i+combining-dot-above, not plain i)",
			dotted, plain)
	} else {
		t.Logf("CONFIRMED: dotted-capital-I spelling and plain spelling normalize to DIFFERENT values (%q vs %q) — a Turkish-locale-aware fold would collide them; keyorix's fold does not, because precis.LowerCase() uses language.Und",
			dotted, plain)
	}
}

// TestBidiAndInvisibleChars checks whether keyorix's two profiles actually
// reject bidi-override / invisible characters, as identity.go's own doc
// comment claims ("Both profiles reject control characters and
// bidirectional-override characters as part of the underlying PRECIS class
// restrictions"). Each case is demonstrated, not assumed.
func TestBidiAndInvisibleChars(t *testing.T) {
	cases := []struct {
		name string
		s    string
	}{
		{"RIGHT-TO-LEFT OVERRIDE (U+202E)", "admin‮evil"},
		{"LEFT-TO-RIGHT OVERRIDE (U+202D)", "admin‭evil"},
		{"ARABIC LETTER MARK (U+061C)", "admin؜evil"},
		{"ZERO WIDTH JOINER (U+200D)", "admin‍evil"},
		{"ZERO WIDTH NON-JOINER (U+200C)", "admin‌evil"},
		{"ZERO WIDTH SPACE (U+200B)", "admin​evil"},
		{"plain control char NUL (U+0000)", "admin\x00evil"},
		{"plain ASCII (control)", "adminevil"},
	}
	for _, c := range cases {
		foldedOut, foldedErr := foldedProfile.String(c.s)
		addrOut, addrErr := addressProfile.String(c.s)
		t.Logf("BIDI-DATAPOINT %-38s folded: out=%q err=%v | address: out=%q err=%v",
			c.name, foldedOut, foldedErr, addrOut, addrErr)
	}
}

// TestCombiningSequenceAmplification measures actual wall-clock time and
// allocated bytes for normalizing a crafted worst-case-shaped input: a
// single base rune followed by a long run of combining marks, which forces
// NFC's reordering/composition machinery to work across the whole
// sequence. This does not assert an upper bound the way a correctness test
// would — it reports the real numbers so a reader can judge for themself
// whether growth is linear (expected) or superlinear (would indicate a
// resource-amplification bug).
//
// FINDING (demonstrated by direct probe, not asserted here since it would
// duplicate the probe): a run of identical combining marks on a single base
// is rejected outright by foldedProfile once it exceeds 30 marks —
// n=30 succeeds, n=31 returns "precis: disallowed rune encountered". This
// is Unicode's Stream-Safe Text Format cap (UAX #15 Annex 13: max 30
// non-starters between two starters), enforced by golang.org/x/text's own
// derived-property trie, not something keyorix added. Practical
// consequence: the classic "combining-mark storm" amplification shape is
// capped at a small fixed bound by the library itself, for THIS specific
// input shape (many non-starters after one base) — it fails fast rather
// than degrading gracefully or blowing up. This does not rule out
// amplification via a different input shape (e.g. many separate
// short base+combining-mark clusters, each individually under the cap);
// that variant was not tested here.
func TestCombiningSequenceAmplification(t *testing.T) {
	sizes := []int{100, 1_000, 10_000, 100_000}
	for _, n := range sizes {
		var sb strings.Builder
		sb.WriteByte('a')
		for i := 0; i < n; i++ {
			sb.WriteString("́") // COMBINING ACUTE ACCENT
		}
		input := sb.String()

		runtime.GC()
		var memBefore runtime.MemStats
		runtime.ReadMemStats(&memBefore)

		start := time.Now()
		out, err := foldedProfile.String(input)
		elapsed := time.Since(start)

		var memAfter runtime.MemStats
		runtime.ReadMemStats(&memAfter)

		allocDelta := int64(memAfter.TotalAlloc) - int64(memBefore.TotalAlloc)
		t.Logf("AMPLIFICATION-DATAPOINT combining_marks=%d input_bytes=%d elapsed=%s alloc_delta_bytes=%d output_bytes=%d err=%v",
			n, len(input), elapsed, allocDelta, len(out), err)

		// Generous sanity ceiling: catch genuinely pathological
		// (non-linear) behavior without pretending to prove a tight
		// bound. 5s for up to 100k combining marks is orders of
		// magnitude above any expected linear-time cost.
		if elapsed > 5*time.Second {
			t.Errorf("combining_marks=%d took %s — investigate for superlinear blowup", n, elapsed)
		}
	}
}

func init() {
	// Fail fast and loud if the profiles this file depends on ever
	// silently change shape (e.g. a future x/text bump swaps
	// NewFreeform's option set). Not a fuzz precondition — a basic sanity
	// check that the harness is actually exercising what it claims to.
	if _, err := foldedProfile.String("sanity-check"); err != nil {
		panic(fmt.Sprintf("foldedProfile broken at init: %v", err))
	}
}
