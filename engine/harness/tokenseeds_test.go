package harness

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A tiny parser: its keywords live in a switch, a comparison, a map table and a
// strings.HasPrefix call; error messages and long text are not tokens.
const tinyParser = `package tiny

import "strings"

var kinds = map[string]int{"alpha": 1, "beta": 2}

func Parse(s string) (int, error) {
	switch s {
	case "begin":
		return 1, nil
	case "finish", "stop":
		return 2, nil
	}
	if s == "@marker" || strings.HasPrefix(s, "#pragma") {
		return 3, nil
	}
	if len(s) > 0 && s[0] == '%' {
		return 4, nil
	}
	return kinds[s], errBad("this is a long sentence used as an error message, not a token")
}

type errBad string

func (e errBad) Error() string { return string(e) }
`

func writeTiny(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tiny.go"), []byte(tinyParser), 0o644); err != nil {
		t.Fatal(err)
	}
	// a test file and a sub-directory: the test literal is not a token, the sub-directory file is
	if err := os.WriteFile(filepath.Join(dir, "tiny_test.go"), []byte("package tiny\nfunc f(s string) bool { return s == \"fromtest\" }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sub", "deeper"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "sub.go"), []byte("package sub\nfunc g(s string) bool { return s != \"subtoken\" }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "deeper", "d.go"), []byte("package deeper\nfunc g(s string) bool { return s == \"tooDeep\" }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// testdata holds fixtures and may hold crash inputs: never read for tokens
	if err := os.MkdirAll(filepath.Join(dir, "testdata"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testdata", "crash.go"), []byte("package x\nfunc g(s string) bool { return s == \"crashbytes\" }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestExtractTokensFindsWhatTheParserReactsTo(t *testing.T) {
	got := map[string]bool{}
	for _, tok := range ExtractTokens(writeTiny(t)) {
		got[tok] = true
	}
	for _, want := range []string{"begin", "finish", "stop", "@marker", "#pragma", "%", "alpha", "beta", "subtoken"} {
		if !got[want] {
			t.Errorf("token %q not extracted; got %v", want, got)
		}
	}
	for _, not := range []string{"fromtest", "tooDeep", "crashbytes", "this is a long sentence used as an error message, not a token"} {
		if got[not] {
			t.Errorf("%q must not be a token", not)
		}
	}
}

func TestTokenSeedsComposeStructuredDeterministicBounded(t *testing.T) {
	dir := writeTiny(t)
	a, b := TokenSeeds(dir), TokenSeeds(dir)
	if len(a) == 0 || len(a) > MaxTokenSeeds {
		t.Fatalf("got %d token seeds, want 1..%d", len(a), MaxTokenSeeds)
	}
	if len(a) != len(b) {
		t.Fatal("not deterministic: lengths differ")
	}
	var joined, quoted, bracketed bool
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			t.Fatalf("not deterministic at %d", i)
		}
		if len(a[i]) > MaxTokenSeedBytes {
			t.Fatalf("seed %d has %d bytes", i, len(a[i]))
		}
		s := string(a[i])
		joined = joined || (strings.Contains(s, "begin") && strings.ContainsAny(s, " \n,:") && len(s) > len("begin"))
		quoted = quoted || strings.HasPrefix(s, `"`)
		bracketed = bracketed || strings.HasPrefix(s, "[") || strings.HasPrefix(s, "{")
	}
	if !joined || !quoted || !bracketed {
		t.Errorf("composition kinds missing: joined=%v quoted=%v bracketed=%v", joined, quoted, bracketed)
	}
}

func TestTokenSeedsAreCappedWhateverTheTokenCount(t *testing.T) {
	var toks []string
	for i := 0; i < 500; i++ {
		toks = append(toks, strings.Repeat("k", 40)+string(rune('a'+i%26))+strings.Repeat("z", i%7))
	}
	seeds := ComposeTokenSeeds(toks)
	if len(seeds) > MaxTokenSeeds {
		t.Fatalf("%d seeds, cap %d", len(seeds), MaxTokenSeeds)
	}
	for _, s := range seeds {
		if len(s) > MaxTokenSeedBytes {
			t.Fatalf("seed of %d bytes", len(s))
		}
	}
}

// CollectSeeds keeps its old seeds first and unchanged, and appends the token seeds after them.
func TestCollectSeedsAppendsTokenSeedsAfterTheOldOnes(t *testing.T) {
	dir := writeTiny(t)
	// testdata files are starting inputs by themselves; keep the test about the test literal
	if err := os.RemoveAll(filepath.Join(dir, "testdata")); err != nil {
		t.Fatal(err)
	}
	all := CollectSeeds(dir, DefaultSeeds)
	toks := TokenSeeds(dir)
	if len(toks) == 0 || len(all) < len(toks) {
		t.Fatalf("token seeds %d, all %d", len(toks), len(all))
	}
	tail := all[len(all)-len(toks):]
	for i := range toks {
		if !bytes.Equal(tail[i], toks[i]) {
			t.Fatalf("token seed %d is not at the tail", i)
		}
	}
	// the test literal of the package is still the first starting input
	if !bytes.Equal(all[0], []byte("fromtest")) {
		t.Fatalf("first seed %q, want the test literal", all[0])
	}
}
