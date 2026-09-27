// Standalone fuzz + differential-review harness for github.com/go-chi/cors,
// pinned to Keyorix's exact go.mod version v1.2.2 (server/http/router.go wires
// cors.Handler(cors.Options{...}) directly in front of every HTTP route,
// AllowCredentials: true). See keyorix-private research notes for the full
// writeup; summary of what this file checks:
//
//  1. For a set of realistic AllowedOrigins configurations -- mirroring
//     Keyorix's actual production/development configs
//     (server/config/production.yaml, server/config/web-enabled.yaml,
//     server/http/router.go's getAllowedOrigins) plus a couple of adversarial
//     variants -- the library's actual accept/reject decision for a fuzzed
//     Origin header value must match a hand-written, spec-correct reference
//     implementation of the SAME intended policy (referenceAllowed below).
//     This is checked for every "well-formed" config (exact origins, and a
//     correctly-written "scheme://*.host" subdomain wildcard).
//
//  2. The middleware must never panic on any Origin header value, including
//     malformed/oversized/non-UTF-8 byte sequences, for ANY of the configs
//     (including the deliberately-adversarial "missing dot" wildcard below).
//
//  3. A separate, non-fuzz test (TestCORSMissingDotWildcardBypass) documents
//     a concrete, deterministic finding: go-chi/cors's wildcard matching
//     (utils.go's wildcard.match) is a raw prefix+suffix substring test on
//     the whole origin string with NO enforcement of a label/dot boundary.
//     If an operator's AllowedOrigins entry is missing the separating dot
//     before a wildcard's fixed suffix -- e.g. "https://*example.com" typed
//     instead of the correct "https://*.example.com" -- the library accepts
//     ANY origin that merely ends with the literal characters "example.com",
//     including a totally unrelated, attacker-registerable domain such as
//     "https://attacker-controlled-example.com". Keyorix's own config
//     validator (validateAllowedOrigins, internal/config/config.go:2377)
//     does not reject this: it only bans a bare literal "*" and otherwise
//     accepts any well-formed origin URL, wildcard character included. This
//     is a caller-responsibility hazard (same shape as this campaign's
//     JWT/pgx/xrv findings), not a crash bug in the library -- Keyorix's
//     shipped configs (checked below, no live exploit) do not currently use
//     any wildcard entry.
package libsfuzz

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/cors"
)

// newCORSHandler builds a middleware chain that mirrors Keyorix's real
// server/http/router.go wiring (same AllowedMethods/AllowedHeaders/
// ExposedHeaders/MaxAge/AllowCredentials -- only AllowedOrigins varies here)
// around a minimal 200-OK handler.
func newCORSHandler(origins []string) http.Handler {
	mw := cors.Handler(cors.Options{
		AllowedOrigins:   origins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token", "X-Requested-With"},
		ExposedHeaders:   []string{"Link", "X-Total-Count", "X-Page-Count"},
		MaxAge:           300,
		AllowCredentials: true,
	})
	return mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
}

type corsConfig struct {
	name string
	// origins is the raw AllowedOrigins list this config was built from --
	// kept alongside the handler so referenceAllowed can be evaluated against
	// the exact same policy.
	origins []string
	handler http.Handler
	// wellFormed marks configs where referenceAllowed is trusted to model the
	// SAME intended policy as the AllowedOrigins list (i.e. the fuzz target's
	// equality invariant is enforced). Left false for the deliberately
	// malformed "missing dot" config, where a divergence is the known,
	// already-documented finding rather than something for the live fuzz run
	// to (re-)discover on every execution.
	wellFormed bool
}

var (
	// Mirrors server/config/production.yaml's allowed_origins (exact, no
	// wildcards -- this is what Keyorix actually ships).
	prodLikeOrigins = []string{"https://app.example.com", "https://www.app.example.com"}

	// Mirrors router.go's getAllowedOrigins() development branch (exact, no
	// wildcards).
	devLikeOrigins = []string{
		"http://localhost:3000",
		"http://localhost:5173",
		"http://127.0.0.1:3000",
		"http://127.0.0.1:5173",
	}

	// A CORRECTLY formed subdomain wildcard an operator might reasonably add
	// for a multi-tenant dashboard. Passes Keyorix's validateAllowedOrigins
	// today unmodified (it only bans a bare literal "*").
	wellFormedWildcardOrigins = []string{"https://*.example.com"}

	// The SAME operator intent, but missing the dot before the wildcard's
	// fixed suffix -- see TestCORSMissingDotWildcardBypass. Also passes
	// validateAllowedOrigins unmodified.
	missingDotWildcardOrigins = []string{"https://*example.com"}

	// Mixed-case entry, to check the library's documented (cors.go:127-128)
	// deliberate deviation from the CORS spec's case-sensitive origin match.
	mixedCaseOrigins = []string{"https://App.Example.COM"}
)

var testConfigs = []corsConfig{
	{"prod-like-exact", prodLikeOrigins, newCORSHandler(prodLikeOrigins), true},
	{"dev-like-exact", devLikeOrigins, newCORSHandler(devLikeOrigins), true},
	{"wellformed-wildcard", wellFormedWildcardOrigins, newCORSHandler(wellFormedWildcardOrigins), true},
	{"mixedcase-exact", mixedCaseOrigins, newCORSHandler(mixedCaseOrigins), true},
	{"missingdot-wildcard", missingDotWildcardOrigins, newCORSHandler(missingDotWildcardOrigins), false},
}

// referenceAllowed is a hand-written, spec-correct reference implementation
// of the INTENDED policy behind an exact-origin list or a well-formed
// "scheme://*.host" subdomain wildcard entry. It is deliberately independent
// of go-chi/cors's own wildcard.match (utils.go) so a fuzz run comparing the
// two can catch a real divergence between what a config author intended and
// what the library actually matches.
//
// Matching rules (case-insensitive throughout, mirroring cors.go's own
// strings.ToLower normalization):
//   - an exact entry matches only the identical origin string.
//   - an entry containing the literal substring "*." is treated as
//     "scheme-and-slashes><base-domain>" with the wildcard covering exactly
//     one or more leading labels: it matches any PROPER subdomain
//     (scheme://sub.base) but requires a '.' boundary immediately before
//     "base" -- i.e. it does NOT match an unrelated domain that merely ends
//     with the same trailing characters (e.g. "https://evil-example.com"
//     must NOT match "https://*.example.com"), and, matching conventional
//     wildcard-certificate semantics (and go-chi/cors's own actual, verified
//     behavior for this pattern shape), it does NOT match the bare apex
//     domain itself (scheme://base) -- that would need a separate, explicit
//     allowlist entry.
//   - any other embedded "*" (no following dot) does not correspond to a
//     known subdomain-wildcard idiom; referenceAllowed treats such an entry
//     as a literal (i.e. it will not match anything other than that exact
//     string), since there is no well-defined "intended" broader match for a
//     malformed pattern. This is what makes the missing-dot config's
//     divergence from the library visible: the library still applies its own
//     raw prefix+suffix substring rule to it.
func referenceAllowed(origins []string, origin string) bool {
	lo := strings.ToLower(origin)
	for _, pat := range origins {
		lp := strings.ToLower(pat)
		if lp == lo {
			return true
		}
		idx := strings.Index(lp, "*.")
		if idx < 0 {
			continue
		}
		schemeAndSlashes := lp[:idx] // e.g. "https://"
		base := lp[idx+2:]           // e.g. "example.com" (leading dot consumed)
		if base == "" || !strings.HasPrefix(lo, schemeAndSlashes) {
			continue
		}
		rest := lo[len(schemeAndSlashes):]
		if strings.HasSuffix(rest, "."+base) {
			return true
		}
	}
	return false
}

// headerAllowsOrigin reports whether the response actually set
// Access-Control-Allow-Origin to origin -- checked via explicit key presence
// rather than Header.Get()'s return value, because Get returns "" both when
// the header is genuinely absent AND when origin itself is "" and the header
// happens to be present with an empty value; comparing Get()'s result
// directly against origin would silently treat "no header at all" and
// "header present, equal to an empty origin" as the same (false-positive)
// outcome when origin == "".
func headerAllowsOrigin(h http.Header, origin string) bool {
	vals, ok := h["Access-Control-Allow-Origin"]
	return ok && len(vals) == 1 && vals[0] == origin
}

// actualAllowed drives the real go-chi/cors middleware exactly the way a
// browser's simple (non-preflight) cross-origin request would, and reports
// whether it decided to reflect the Origin back in
// Access-Control-Allow-Origin. A panic here is a real finding on its own
// (never expected from this library per the source review) -- it is left to
// propagate and fail the (sub)test/fuzz iteration loudly rather than being
// silently absorbed.
func actualAllowed(h http.Handler, origin string) bool {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// Bypass http.Header.Set/Add's canonicalization-only behavior and assign
	// the raw value directly, so even a fuzz-generated non-UTF-8 or
	// control-character-laden string reaches the library exactly as given
	// (this never goes over a real wire in this harness, so there is no
	// transport-level header sanitization to interfere with the test).
	req.Header["Origin"] = []string{origin}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return headerAllowsOrigin(rec.Header(), origin)
}

// actualAllowedPreflight drives the real middleware as a CORS preflight
// (OPTIONS + Access-Control-Request-Method), exercising handlePreflight
// (isOriginAllowed + isMethodAllowed + areHeadersAllowed) instead of
// handleActualRequest.
func actualAllowedPreflight(h http.Handler, origin string) bool {
	req := httptest.NewRequest(http.MethodOptions, "/", nil)
	req.Header["Origin"] = []string{origin}
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "X-Requested-With")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return headerAllowsOrigin(rec.Header(), origin)
}

// FuzzCORSOriginAllowed is the native Go fuzz target (step 4/5 of the review
// methodology). For every configured policy it asserts:
//
//   - the middleware never panics on any Origin header value, including
//     malformed/oversized/non-UTF-8 byte sequences disguised as a string; and
//   - for every WELL-FORMED policy (see corsConfig.wellFormed), the library's
//     actual accept/reject decision -- for both a simple request and a
//     preflight request -- exactly matches referenceAllowed's spec-correct
//     decision for the SAME policy.
//
// The deliberately-malformed "missing dot" wildcard config is still driven
// through the handler on every iteration (so a panic there would still be
// caught), but is excluded from the equality assertion: its divergence from
// referenceAllowed is a known, already-documented finding (see
// TestCORSMissingDotWildcardBypass), not something the live fuzz run is
// expected to newly discover -- asserting equality there would make the
// fuzzer fail on its very first execution instead of exploring the corpus.
func FuzzCORSOriginAllowed(f *testing.F) {
	seeds := []string{
		"",
		"null",
		"https://app.example.com",
		"https://APP.EXAMPLE.COM",
		"https://www.app.example.com",
		"http://app.example.com",
		"https://app.example.com:8443",
		"https://evil.com",
		"https://example.com",
		"https://x.example.com",
		"https://a.b.example.com",
		"https://evil.example.com.attacker.com",
		"https://attacker-controlled-example.com",
		"https://evil-example.com",
		"https://example.com.attacker.com",
		"https://app.example.com.",
		"https://user@app.example.com",
		"https://app.example.com/path",
		"https://app.example.com?q=1",
		"https://app.example.com#frag",
		"http://localhost:3000",
		"http://127.0.0.1:5173",
		"HTTPS://APP.EXAMPLE.COM",
		"https://xn--e1aybc.example.com",
		"https://app.example.com\r\nX-Injected: 1",
		"https://app.example.com\x00.attacker.com",
		strings.Repeat("a", 8192) + ".example.com",
		string([]byte{0xff, 0xfe, 0xfd}),
		"https://",
		"*",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, origin string) {
		for _, cfg := range testConfigs {
			gotSimple := actualAllowed(cfg.handler, origin)
			gotPreflight := actualAllowedPreflight(cfg.handler, origin)

			if !cfg.wellFormed {
				// Malformed-pattern config: only the never-panic property is
				// checked here (already exercised by the calls above). The
				// known equality divergence is documented separately.
				continue
			}

			want := referenceAllowed(cfg.origins, origin)
			if gotSimple != want {
				t.Fatalf("config %q: simple-request divergence for origin %q: library=%v reference=%v",
					cfg.name, origin, gotSimple, want)
			}
			if gotPreflight != want {
				t.Fatalf("config %q: preflight divergence for origin %q: library=%v reference=%v",
					cfg.name, origin, gotPreflight, want)
			}
		}
	})
}

// TestCORSMissingDotWildcardBypass is the deterministic, non-fuzz
// demonstration of the finding described in this file's header comment. It
// doubles as the positive control for the differential mechanism above: it
// proves referenceAllowed + actualAllowed are capable of DETECTING a real
// divergence (i.e. the comparison is not vacuously always-equal), by
// exhibiting one on the "missingdot-wildcard" config, while confirming the
// SAME mechanism reports no divergence for the correctly-written
// "wellformed-wildcard" config on the same inputs.
func TestCORSMissingDotWildcardBypass(t *testing.T) {
	missingDot := testConfigs[4] // "missingdot-wildcard": ["https://*example.com"]
	wellFormed := testConfigs[2] // "wellformed-wildcard": ["https://*.example.com"]
	if missingDot.name != "missingdot-wildcard" || wellFormed.name != "wellformed-wildcard" {
		t.Fatalf("test fixture reordered; fix the indices (got %q, %q)", missingDot.name, wellFormed.name)
	}

	cases := []struct {
		origin      string
		legitSub    bool // true if this is a genuine subdomain of example.com
		description string
	}{
		{"https://sub.example.com", true, "legitimate subdomain -- should be allowed by both patterns"},
		{"https://attacker-controlled-example.com", false, "unrelated attacker-registerable domain that merely ends in the literal text \"example.com\""},
		{"https://evil-example.com", false, "another unrelated domain sharing only a textual suffix, not a DNS subdomain relationship"},
	}

	for _, tc := range cases {
		t.Run(tc.description, func(t *testing.T) {
			// The correctly-written pattern behaves exactly as intended in all
			// three cases (this is the "clean" half of the positive control).
			gotWellFormed := actualAllowed(wellFormed.handler, tc.origin)
			wantWellFormed := referenceAllowed(wellFormed.origins, tc.origin)
			if gotWellFormed != wantWellFormed {
				t.Fatalf("wellformed-wildcard unexpectedly diverged for %q: library=%v reference=%v", tc.origin, gotWellFormed, wantWellFormed)
			}
			if gotWellFormed != tc.legitSub {
				t.Fatalf("wellformed-wildcard for %q: got allowed=%v, want %v", tc.origin, gotWellFormed, tc.legitSub)
			}

			// The missing-dot pattern is where the bug lives: the library
			// (raw prefix+suffix substring match) allows ALL three origins,
			// including the two that are not actually subdomains of
			// example.com at all -- a bare one-character typo turns a
			// same-origin allowlist into an attacker-registerable-domain
			// allowlist.
			gotBroken := actualAllowed(missingDot.handler, tc.origin)
			if !gotBroken {
				t.Fatalf("expected missingdot-wildcard to (incorrectly) allow %q, but it did not -- the finding may no longer reproduce against this go-chi/cors version", tc.origin)
			}
			if tc.legitSub {
				return
			}
			// This is the actual security-relevant assertion: an origin that
			// is NOT a subdomain of example.com, per referenceAllowed's
			// spec-correct policy, is nonetheless granted
			// Access-Control-Allow-Origin (with AllowCredentials: true,
			// matching Keyorix's real router.go config) by the library given
			// this one-character-typo'd pattern.
			wantIntended := referenceAllowed(wellFormedWildcardOrigins, tc.origin) // what the author almost certainly meant
			if wantIntended {
				t.Fatalf("test bug: %q was supposed to be a non-subdomain negative case", tc.origin)
			}
			if gotBroken == wantIntended {
				t.Fatalf("expected a divergence for %q (library=%v, intended=%v) -- positive control failed to detect the known bypass", tc.origin, gotBroken, wantIntended)
			}
		})
	}
}

// TestCORSKeyorixShippedConfigsHaveNoWildcard is a small guard confirming the
// premise stated in this file's header and in the final report: Keyorix's own
// shipped configuration (server/config/production.yaml,
// server/config/web-enabled.yaml, router.go's getAllowedOrigins default) uses
// only exact origins today, so the missing-dot wildcard hazard above is
// latent, not currently exploitable. This is a snapshot of those literal
// values as read from the repository at review time (2026-09-24) -- it is not
// wired to the actual YAML files (this harness lives in a standalone module
// with no dependency on Keyorix's own config package), so it will not catch a
// future change to those files; it documents what was verified by hand.
func TestCORSKeyorixShippedConfigsHaveNoWildcard(t *testing.T) {
	shipped := [][]string{prodLikeOrigins, devLikeOrigins}
	for _, origins := range shipped {
		for _, o := range origins {
			if strings.Contains(o, "*") {
				t.Fatalf("shipped-config fixture %q unexpectedly contains a wildcard -- update this test to match the real files if that changed", o)
			}
		}
	}
}
