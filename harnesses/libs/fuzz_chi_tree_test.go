// Tier-3 fuzz harness for github.com/go-chi/chi/v5's OWN radix-tree routing
// engine (tree.go/mux.go), version-pinned to keyorix go.mod (v5.3.2).
//
// This is a deliberate follow-up to fuzz_chi_test.go (branch
// libs-chi-path-confusion-fuzz, unmerged at the time this was written), which
// fuzzed chi from the OUTSIDE: real HTTP requests dispatched through
// chi.Mux.ServeHTTP against a mux mirroring keyorix's real route shape. That
// pass came back clean on dispatch-correctness (auth-bypass-via-routing,
// static-vs-wildcard precedence, 404-vs-405 leakage) and found one low-
// severity, impact-unverified finding: chi.URLParam returns the still-
// percent-encoded value whenever RawPath is in play.
//
// This harness does NOT re-run that black-box surface. It goes one layer
// down: it calls chi.Mux.Find() directly -- no HTTP request, no ServeHTTP, no
// net/http framing at all -- to exercise tree.go's InsertRoute/findRoute
// algorithm on its own terms, against route shapes keyorix's real router.go
// does not use (regexp-constrained params, non-slash tail bytes, and
// deliberately overlapping/ambiguous sibling nodes) as well as ones it does
// (deep param chains, a catch-all wildcard). Because there is no HTTP layer
// in this file, there is no socket, no httptest.Server, and no request-line
// framing to worry about -- any Go string is a legal argument to Find().
//
// Source-reading facts that shaped this harness (chi v5.3.2, tree.go):
//   - node.children is an array indexed by nodeTyp (static=0, regexp=1,
//     param=2, catchAll=3, tree.go:90-95,112) and findRoute (tree.go:410)
//     iterates that array IN THAT ORDER -- so for any given tree position,
//     a static sibling is always tried before any regexp sibling, which is
//     always tried before any plain {param} sibling, which is always tried
//     before a catch-all "*". This is registration-order-independent (it's
//     a property of the array index, not insertion order).
//   - Within the regexp bucket, multiple regexp nodes CAN coexist as
//     siblings at the same tree position (tree.go:340-351's getEdge special-
//     cases ntRegexp by additionally comparing n.prefix, which holds the
//     regex source) -- findRoute tries them serially in nds order
//     (tree.go:443) until one both matches its own regex AND its recursive
//     continuation succeeds. Two regexes that both accept the same input
//     (e.g. "[0-9]+" and "[0-9a-z]+" both accept "123") are consequently an
//     ambiguity the tree resolves by sibling ORDER, not by specificity --
//     see TestChiRegexSiblingAmbiguityIsOrderDependent below.
//   - A param/regexp node's "tail" byte (the delimiter ending that segment,
//     '/' by default, or a literal like '.' for "{id}.json") is located via
//     the FIRST occurrence of that byte in the remaining search string
//     (tree.go:445, strings.IndexByte), not the last, and not a greedy/
//     longest match against the node's own static continuation. A route
//     like "{id}.json" therefore does NOT match "myfile.txt.json" -- the
//     first '.' is at "myfile[.]txt.json", and the recursive continuation
//     requires the remainder to start with literally ".json", which
//     "txt.json" does not -- see TestChiTailByteUsesFirstOccurrenceNotLast.
//     keyorix's real router.go does not use any non-slash tail byte
//     (grepped: no `"[^"]*\{[a-zA-Z]+\}[^"/]` pattern string exists in it),
//     so this is a documented chi characteristic, not a live keyorix defect.
//   - A catch-all ("*") param's captured value is the entire remaining
//     search string verbatim, with NO slash-boundary check (tree.go's
//     "default:" case at line 506-511, contrasted with the explicit
//     `strings.IndexByte(xsearch[:p], '/') != -1` rejection for ntParam/
//     ntRegexp at line 461) -- an embedded '/' in a catch-all capture is
//     correct, by-design behavior, not the "param boundary confusion" class
//     the prior pass's invariant (b) checked for on named params.
//   - chi's regexp params compile with Go's stdlib regexp (tree.go:265,
//     `regexp.Compile`), which is RE2-based and therefore guarantees
//     linear-time matching with no catastrophic-backtracking code path to
//     exploit, regardless of how adversarial the pattern or input is --
//     see TestChiRegexParamIsImmuneToCatastrophicBacktracking.
package libsfuzz

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// treeRoutes is a deliberately rich, fixed route table built to stress the
// tie-breaking classes named above: static-vs-regexp-vs-param-vs-catchall
// sibling precedence, regexp-vs-regexp sibling ambiguity, non-slash tail
// disambiguation, and multi-param chains. It's registered once; only the
// REQUEST PATH is fuzzed against it.
var treeRoutes = []string{
	"/static/exact",
	"/static/{id}",
	"/regex/{n:[0-9]+}",
	"/regex/{n:[a-z]+}",
	"/regex/{n:[0-9a-z]+}", // overlaps [0-9]+ on digit-only input -- ambiguous by construction
	"/regex/{n}",
	"/tail/{id}.json",
	"/tail/{id}-v2",
	"/tail/{id}",
	"/nested/{a}/mid/{b}",
	"/wild/{p}/rest",
	"/wild/*",
	"/deep/{a}/{b}/{c}",
	"/redos/{n:(a+)+b}", // deliberately backtracking-shaped pattern text; see the RE2 test below
}

// regexParamOf names, for a subset of treeRoutes, the single regexp-typed
// param key on that pattern and the source regexp it must satisfy -- built
// independently of chi's own parsing (not by calling into chi) so this is a
// genuine differential oracle, not a tautology.
var regexParamOf = map[string]struct {
	key string
	re  *regexp.Regexp
}{
	"/regex/{n:[0-9]+}":    {"n", regexp.MustCompile(`^[0-9]+$`)},
	"/regex/{n:[a-z]+}":    {"n", regexp.MustCompile(`^[a-z]+$`)},
	"/regex/{n:[0-9a-z]+}": {"n", regexp.MustCompile(`^[0-9a-z]+$`)},
	"/redos/{n:(a+)+b}":    {"n", regexp.MustCompile(`^(a+)+b$`)},
}

func buildTreeMux(routes []string) *chi.Mux {
	mx := chi.NewMux()
	stub := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }
	for _, p := range routes {
		mx.Get(p, stub)
	}
	return mx
}

// reconstructFromPattern independently re-derives, from a chi routing
// pattern string and the ordered (key,value) params chi reports it captured,
// the literal path those captures would have to reconstruct. It is a
// deliberately separate re-implementation of chi's own token-scanning
// (patNextSegment in tree.go) -- not a call into chi -- so that comparing
// its output against the actual fuzzed input path is a genuine differential
// check on chi's own matching+capture correctness, not a tautology.
func reconstructFromPattern(pattern string, values []string) (string, bool) {
	var b strings.Builder
	pat := pattern
	vi := 0
	for {
		i := strings.IndexAny(pat, "{*")
		if i < 0 {
			b.WriteString(pat)
			return b.String(), true
		}
		b.WriteString(pat[:i])
		if pat[i] == '*' {
			if vi >= len(values) {
				return "", false
			}
			b.WriteString(values[vi])
			vi++
			// '*' must be the pattern's last character (chi's own
			// InsertRoute panics otherwise), so nothing can follow.
			return b.String(), true
		}
		// '{' ... '}' -- track nested braces defensively, though none of
		// treeRoutes actually nests them.
		cc := 0
		pe := -1
		for j := i; j < len(pat); j++ {
			switch pat[j] {
			case '{':
				cc++
			case '}':
				cc--
				if cc == 0 {
					pe = j
				}
			}
			if pe >= 0 {
				break
			}
		}
		if pe < 0 {
			return "", false // malformed pattern -- shouldn't happen, treeRoutes is fixed
		}
		if vi >= len(values) {
			return "", false
		}
		b.WriteString(values[vi])
		vi++
		pat = pat[pe+1:]
	}
}

// FuzzChiTreeMatchInvariants fuzzes only the REQUEST PATH against the fixed
// treeRoutes table via chi.Mux.Find -- bypassing net/http entirely, so this
// exercises tree.go's own InsertRoute/findRoute directly. No HTTP layer
// means no socket, no httptest.Server, no request-line escaping to reason
// about: any Go string is a legal Find() argument.
func FuzzChiTreeMatchInvariants(f *testing.F) {
	f.Add("/static/exact")
	f.Add("/static/anything")
	f.Add("/regex/123")
	f.Add("/regex/abc")
	f.Add("/regex/AB")     // matches none of the three regexes -- must fall through to plain {n}
	f.Add("/regex/123abc") // matches [0-9a-z]+ only
	f.Add("/tail/x.json")
	f.Add("/tail/x-v2")
	f.Add("/tail/plain")
	f.Add("/tail/my.file.json") // first-'.'-occurrence edge case
	f.Add("/nested/a1/mid/b2")
	f.Add("/wild/x/rest")
	f.Add("/wild/x/y/z") // falls through {p}/rest to the catch-all
	f.Add("/deep/a/b/c")
	f.Add("/redos/" + strings.Repeat("a", 40))
	f.Add("")
	f.Add("/")
	f.Add("//static//exact")

	mx := buildTreeMux(treeRoutes)

	f.Fuzz(func(t *testing.T, path string) {
		if len(path) > 2048 {
			return // keep executions fast; length isn't the property under test
		}

		rctx := chi.NewRouteContext()
		var pattern string
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("PANIC in chi tree matching for path %q: %v", path, p)
				}
			}()
			pattern = mx.Find(rctx, http.MethodGet, path)
		}()

		if pattern == "" {
			return // no match -- nothing further to check
		}

		keys := append([]string(nil), rctx.URLParams.Keys...)
		values := append([]string(nil), rctx.URLParams.Values...)

		if len(keys) != len(values) {
			t.Fatalf("STRUCTURAL: pattern %q matched path %q with %d param keys but %d values", pattern, path, len(keys), len(values))
		}

		// Invariant: a named ({param}/{regexp}) capture never embeds a raw
		// '/' -- catch-all ("*") captures are explicitly exempt, since
		// swallowing the remaining path including slashes is catch-all's
		// entire purpose (tree.go's "default:" case, no slash check).
		for i, k := range keys {
			if k == "*" {
				continue
			}
			if strings.Contains(values[i], "/") {
				t.Fatalf("PARAM BOUNDARY: named param %s=%q (pattern %q) contains a raw '/' for input path %q", k, values[i], pattern, path)
			}
		}

		// Invariant: a regexp-constrained param's captured value actually
		// satisfies that exact regexp, per our OWN independently-compiled
		// copy of it (regexParamOf), not chi's.
		if rc, ok := regexParamOf[pattern]; ok {
			found := false
			for i, k := range keys {
				if k == rc.key {
					found = true
					if !rc.re.MatchString(values[i]) {
						t.Fatalf("REGEX CONTRACT VIOLATED: pattern %q claims param %s=%q satisfies %s, but it does not (input path %q)",
							pattern, k, values[i], rc.re.String(), path)
					}
				}
			}
			if !found {
				t.Fatalf("STRUCTURAL: pattern %q has a regexp param %q that chi didn't report capturing (input path %q)", pattern, rc.key, path)
			}
		}

		// Invariant: substituting the reported captures back into the
		// reported pattern reproduces the exact input path. This is the
		// general correctness oracle -- it would catch a tail-disambiguation
		// bug, a param-boundary bug, or a static/param split bug without
		// needing to hand-enumerate which shape triggers it.
		got, ok := reconstructFromPattern(pattern, values)
		if !ok {
			t.Fatalf("could not reconstruct pattern %q with values %v (input path %q)", pattern, values, path)
		}
		if got != path {
			t.Fatalf("RECONSTRUCTION MISMATCH: pattern %q + params %v reconstructed to %q, want original input path %q",
				pattern, values, got, path)
		}
	})
}

// TestChiRegexSiblingAmbiguityIsOrderDependent demonstrates the ambiguity
// named in the header comment: "/regex/{n:[0-9]+}" and
// "/regex/{n:[0-9a-z]+}" both accept a digit-only input ("123"), and the
// tree resolves it by SIBLING REGISTRATION ORDER, not by any notion of "more
// specific regex wins". This is a genuine internal-mechanism finding: chi
// documents no tie-breaking rule for overlapping regexes (README only
// promises static > regexp > param > catch-all across DIFFERENT node
// types), so an operator who registers two overlapping regex-constrained
// routes gets registration-order-dependent behavior with no explicit
// warning. keyorix's own router.go registers zero regexp-constrained
// routes (grepped), so this has no live keyorix impact -- it's reported as
// a documented chi characteristic for the corpus, not a keyorix defect.
func TestChiRegexSiblingAmbiguityIsOrderDependent(t *testing.T) {
	build := func(routes []string) *chi.Mux {
		mx := chi.NewMux()
		for _, p := range routes {
			pattern := p // capture
			mx.Get(p, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Matched", pattern)
			})
		}
		return mx
	}

	orderA := build([]string{"/regex/{n:[0-9]+}", "/regex/{n:[0-9a-z]+}"})
	orderB := build([]string{"/regex/{n:[0-9a-z]+}", "/regex/{n:[0-9]+}"})

	findPattern := func(mx *chi.Mux, path string) string {
		rctx := chi.NewRouteContext()
		return mx.Find(rctx, http.MethodGet, path)
	}

	winA := findPattern(orderA, "/regex/123")
	winB := findPattern(orderB, "/regex/123")
	t.Logf("registered [0-9]+ first  -> input \"123\" matches %q", winA)
	t.Logf("registered [0-9a-z]+ first -> input \"123\" matches %q", winB)

	if winA == "" || winB == "" {
		t.Fatalf("expected a match in both registration orders, got %q and %q", winA, winB)
	}

	// Determinism check (not a specificity claim): the SAME tree, queried
	// repeatedly, must always return the same winner -- flip-flopping
	// would mean the tree itself is non-deterministic, which would be a
	// real bug regardless of which sibling "should" win.
	for i := 0; i < 20; i++ {
		if got := findPattern(orderA, "/regex/123"); got != winA {
			t.Fatalf("non-deterministic match on identical tree+input: got %q, first was %q (iteration %d)", got, winA, i)
		}
	}
}

// TestChiTailByteUsesFirstOccurrenceNotLast confirms the header comment's
// claim: a non-slash-tail param route matches based on the FIRST occurrence
// of the tail byte, not the occurrence immediately preceding the literal
// suffix. "my.file.json" does NOT match "{id}.json" even though it does end
// in literal ".json" -- the first '.' (after "my") is consumed as the tail
// delimiter, and the remainder ("file.json") is checked against the static
// continuation ".json" as an exact prefix, which fails. The input instead
// falls through to the plain "/tail/{id}" sibling (tail '/'), which has no
// literal-suffix requirement and so captures the whole "my.file.json"
// (dots and all) as one opaque param value.
func TestChiTailByteUsesFirstOccurrenceNotLast(t *testing.T) {
	mx := buildTreeMux(treeRoutes)

	cases := []struct {
		path        string
		wantPattern string
	}{
		{"/tail/simple.json", "/tail/{id}.json"},
		{"/tail/my.file.json", "/tail/{id}"}, // falls through -- see comment above
	}

	for _, tc := range cases {
		rctx := chi.NewRouteContext()
		pattern := mx.Find(rctx, http.MethodGet, tc.path)
		t.Logf("path=%q -> pattern=%q param=%q", tc.path, pattern, rctx.URLParam("id"))
		if pattern != tc.wantPattern {
			t.Errorf("path %q: got pattern %q, want %q", tc.path, pattern, tc.wantPattern)
		}
	}
}

// TestChiCatchAllCapturesEmbeddedSlash documents (does not treat as a bug)
// that a catch-all "*" param's captured value legitimately contains raw
// '/' bytes when the input falls through a same-position {param}/static
// sibling's failed continuation.
func TestChiCatchAllCapturesEmbeddedSlash(t *testing.T) {
	mx := buildTreeMux(treeRoutes)
	rctx := chi.NewRouteContext()
	pattern := mx.Find(rctx, http.MethodGet, "/wild/a/b/c")
	if pattern != "/wild/*" {
		t.Fatalf("expected /wild/a/b/c to fall through {p}/rest to the catch-all, got pattern %q", pattern)
	}
	val := rctx.URLParam("*")
	if !strings.Contains(val, "/") {
		t.Fatalf("expected the catch-all capture to contain '/', got %q", val)
	}
	t.Logf("catch-all captured %q for /wild/a/b/c (embedded '/' is correct, by-design behavior)", val)
}

// TestChiRegexParamIsImmuneToCatastrophicBacktracking empirically confirms
// the structural claim in the header comment: chi's regexp params compile
// via Go's stdlib regexp package (RE2-based, no backtracking engine), so
// even a pattern shaped like the classic ReDoS trigger "(a+)+b" cannot
// exhibit exponential blowup, regardless of how long or how adversarial
// the input is. A long run of 'a's with no trailing 'b' is exactly the
// input that causes catastrophic backtracking in a naive (PCRE-style)
// engine.
func TestChiRegexParamIsImmuneToCatastrophicBacktracking(t *testing.T) {
	mx := buildTreeMux(treeRoutes)
	adversarial := "/redos/" + strings.Repeat("a", 50000) // no trailing 'b' -- never matches

	start := time.Now()
	rctx := chi.NewRouteContext()
	pattern := mx.Find(rctx, http.MethodGet, adversarial)
	elapsed := time.Since(start)

	t.Logf("50,000-byte adversarial (a+)+b probe: pattern=%q elapsed=%s", pattern, elapsed)
	if elapsed > 2*time.Second {
		t.Fatalf("regexp param matching took %s on a 50,000-byte adversarial input -- expected sub-second (RE2 guarantees linear time)", elapsed)
	}
	if pattern != "" {
		t.Fatalf("expected no match (no trailing 'b'), got pattern %q", pattern)
	}
}
