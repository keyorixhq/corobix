package mongoscramwave1

import (
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/xdg-go/stringprep"

	"fuzzcorpus/fuzzguard"
)

// FuzzSASLprepIdempotent fuzzes xdg-go/stringprep v1.0.4's SASLprep profile
// (RFC 4013), which mongo-driver applies to the password before SCRAM-SHA-256
// key derivation. Properties of an accepted output:
//
//  1. idempotent: Prepare(out) succeeds and returns out (mapping, NFKC and the
//     prohibition/bidi checks are each stable on their own output; a second
//     pass that changes the string means two clients could derive different
//     keys from "the same" password);
//  2. valid UTF-8;
//  3. contains no character RFC 4013 §2.3 prohibits that this test can name
//     independently: C.2.1/C.2.2 control characters (unicode.Cc) and C.1.2
//     non-ASCII space (Zs other than U+0020, which step 2.1 maps to SPACE).
func FuzzSASLprepIdempotent(f *testing.F) {
	for _, s := range []string{"correct-horse", "I­X", "Ⅸ", "user name", "ا1", "ﬁx", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var (
			out, out2 string
			err, err2 error
		)
		fuzzguard.FuzzGuard(t.Fatalf, "stringprep.SASLprep.Prepare", func() {
			out, err = stringprep.SASLprep.Prepare(s)
			if err == nil {
				out2, err2 = stringprep.SASLprep.Prepare(out)
			}
		})
		if err != nil {
			return
		}
		if err2 != nil {
			t.Fatalf("SASLprep accepted s but rejects its own output: %v", err2)
		}
		if out2 != out {
			t.Fatalf("SASLprep not idempotent: second pass changed the output (%d -> %d bytes)", len(out), len(out2))
		}
		if !utf8.ValidString(out) {
			t.Fatalf("SASLprep produced invalid UTF-8")
		}
		for _, r := range out {
			if unicode.Is(unicode.Cc, r) {
				t.Fatalf("SASLprep output contains control character U+%04X", r)
			}
			if r != ' ' && unicode.Is(unicode.Zs, r) {
				t.Fatalf("SASLprep output contains non-ASCII space U+%04X", r)
			}
		}
	})
}
