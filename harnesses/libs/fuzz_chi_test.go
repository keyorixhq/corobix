// Standalone fuzz harness for github.com/go-chi/chi/v5, keyorix's HTTP router
// for the entire server/http/handlers/* surface. Version pinned to keyorix
// go.mod (v5.3.2). Mirrors the house style of fuzz_test.go in this module.
//
// Source-reading facts that shaped this harness (chi v5.3.2, mux.go/tree.go):
//   - routeHTTP (mux.go ~452) matches on r.URL.RawPath if non-empty, else
//     r.URL.Path. RawPath is populated by net/url ONLY when the escaped form
//     of the decoded Path would not reproduce the wire bytes exactly (e.g. an
//     encoded slash, unusual percent-encoding, or non-canonical escaping).
//   - tree.go performs ZERO percent-decoding anywhere in FindRoute or in the
//     captured param values (grep confirms no Unescape call in tree.go or
//     context.go). A captured {param} value is therefore exactly the raw
//     substring chi split out -- still percent-encoded if RawPath was used.
//   - chi ships opt-in middleware.CleanPath / StripSlashes / RedirectSlashes,
//     but core mux.go performs NO dot-segment resolution and NO doubled-slash
//     collapsing by default. keyorix's server/http/router.go does not
//     reference any of CleanPath/StripSlashes/RedirectSlashes (grepped), so
//     keyorix's live mux runs with none of that normalization.
//
// Those three facts are exactly the preconditions for the "path confusion"
// CVE class: a reverse proxy / WAF sitting in front of keyorix's Go process
// classifies a raw request path using ITS OWN normalization rules (typically:
// no percent-decoding, some amount of slash-collapsing, no dot-segment
// resolution -- modeled below as naiveIsAdminPrefix), while chi classifies
// the SAME wire bytes via RawPath-preferring, non-decoding, non-cleaning
// literal-segment matching. If the two disagree about whether a path lands in
// an auth-gated route group, a proxy-level access control keyed on path
// prefix can be bypassed.
package libsfuzz

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// ---------------------------------------------------------------------------
// Realistic route table
//
// Shape mirrors keyorix's server/http/router.go: a versioned API prefix, a
// chi.Router.Route group for the resource family (/projects/{id}/secrets/...,
// static sub-paths registered before the {id} wildcard per that file's own
// "static path, before /{id}" convention), and a SEPARATE auth-gated group
// (mirroring router.go's r.Route("/system", ...) node-credential gate, or any
// r.With(RequireScopedPermission...) group) wrapped in r.Use(middleware) --
// the middleware sets a response-header marker so a violation of "handler ran
// implies middleware ran" is directly observable, which is the oracle for
// vulnerability class (e), a middleware-skip auth bypass.
// ---------------------------------------------------------------------------

const (
	hdrRoutePattern  = "X-Route-Pattern" // set post-hoc: which chi pattern matched
	hdrAdminMw       = "X-Admin-Mw"      // set by adminAuth middleware, pre-handler
	hdrAdminHandler  = "X-Admin-Handler" // set by every handler inside /admin
	hdrSystemMw      = "X-System-Mw"     // set by the nested /admin/system group's own middleware
	hdrSystemHandler = "X-System-Handler"
	hdrParamProject  = "X-Param-Project"
	hdrParamSecret   = "X-Param-Secret"
	hdrParamVersion  = "X-Param-Version"
	hdrParamAction   = "X-Param-Action"
)

func adminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(hdrAdminMw, "1")
		next.ServeHTTP(w, r)
	})
}

func systemGroupMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(hdrSystemMw, "1")
		next.ServeHTTP(w, r)
	})
}

// routeRecorder is the outermost, global middleware. It records the FINAL
// matched chi route pattern into a response header after the handler chain
// completes. This mutates httptest.ResponseRecorder's header map post-hoc,
// which is only valid because this harness dispatches in-process via
// mux.ServeHTTP(recorder, req) -- never over a real socket -- so there is no
// "headers already flushed" problem. Noted so this trick is not copy-pasted
// into a real network-facing handler.
func routeRecorder(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if rctx := chi.RouteContext(r.Context()); rctx != nil {
			w.Header().Set(hdrRoutePattern, rctx.RoutePattern())
		}
		// Captured here (via the SAME *http.Request the deeper handlers saw,
		// through the in-place-mutated chi.Context reachable from r.Context())
		// -- NOT via the caller's own *http.Request variable. chi.Mux.ServeHTTP
		// does `r = r.WithContext(...)` on a LOCAL copy of the request pointer
		// before dispatching; that rebinding never propagates back to a
		// pointer the caller already holds, so calling chi.URLParam on the
		// caller's own pre-dispatch *http.Request always silently returns "".
		// This middleware sees the correct, routed `r`, so it's the only
		// place these values can be read from.
		w.Header().Set(hdrParamProject, chi.URLParam(r, "project"))
		w.Header().Set(hdrParamSecret, chi.URLParam(r, "secret"))
		w.Header().Set(hdrParamVersion, chi.URLParam(r, "version"))
		w.Header().Set(hdrParamAction, chi.URLParam(r, "action"))
	})
}

func stubOK(marker string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if marker != "" {
			w.Header().Set(marker, "1")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
}

// buildMux constructs the realistic multi-route mux under test.
func buildMux() *chi.Mux {
	r := chi.NewRouter()
	r.Use(routeRecorder)

	// --- Public, unauthenticated routes.
	r.Get("/api/v1/health", stubOK(""))
	r.Post("/api/v1/auth/login", stubOK(""))

	// --- Resource family: /api/v1/projects/{project}/secrets/...
	// Static sibling ("special") registered BEFORE the {secret} wildcard,
	// matching router.go's own documented convention -- also used below by
	// TestChiRoutePriorityOrderIndependence to confirm registration order
	// does not actually matter for chi's radix tree.
	r.Route("/api/v1/projects/{project}/secrets", func(r chi.Router) {
		r.Get("/", stubOK(""))
		r.Get("/special", stubOK(""))
		r.Get("/{secret}", stubOK(""))
		r.Get("/{secret}/versions", stubOK(""))
		r.Get("/{secret}/versions/{version}", stubOK(""))
	})

	// --- Auth-gated group: /api/v1/admin/... , mirrors router.go's
	// r.Route("/system", func(r chi.Router){ r.Use(...) ... }) shape.
	r.Route("/api/v1/admin", func(r chi.Router) {
		r.Use(adminAuthMiddleware)

		r.Get("/projects/{project}/secrets/{secret}/value", stubOK(hdrAdminHandler))

		// Nested group with ITS OWN middleware, to check that both the outer
		// admin gate and the inner system gate are transitively required --
		// the middleware-skip oracle applies at every nesting level, not
		// just the outermost.
		r.Route("/system", func(r chi.Router) {
			r.Use(systemGroupMiddleware)
			r.Post("/init", func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set(hdrAdminHandler, "1")
				w.Header().Set(hdrSystemHandler, "1")
				w.WriteHeader(http.StatusOK)
			})
			r.Get("/{action}", func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set(hdrAdminHandler, "1")
				w.Header().Set(hdrSystemHandler, "1")
				w.WriteHeader(http.StatusOK)
			})
		})
	})

	return r
}

// naiveIsAdminPrefix models a reverse proxy / WAF doing path-prefix access
// control on the raw wire bytes of the request line: it strips a query
// string and collapses runs of '/' (many proxies do this much), but performs
// NO percent-decoding and NO dot-segment resolution (also realistic -- an
// nginx `location /api/v1/admin/ { }` prefix match works this way by
// default). This is the "proxy's view" side of the path-confusion oracle.
var multiSlashRE = regexp.MustCompile(`/+`)

func naiveIsAdminPrefix(rawPath string) bool {
	p := rawPath
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	collapsed := multiSlashRE.ReplaceAllString(p, "/")
	return collapsed == "/api/v1/admin" || strings.HasPrefix(collapsed, "/api/v1/admin/")
}

// ---------------------------------------------------------------------------
// Structured path generator
// ---------------------------------------------------------------------------

var projectShapes = []string{
	"/api/v1/projects/%s/secrets",
	"/api/v1/projects/%s/secrets/special",
	"/api/v1/projects/%s/secrets/%s",
	"/api/v1/projects/%s/secrets/%s/versions",
	"/api/v1/projects/%s/secrets/%s/versions/%s",
}

var adminShapes = []string{
	"/api/v1/admin/projects/%s/secrets/%s/value",
	"/api/v1/admin/system/init",
	"/api/v1/admin/system/%s",
}

// sanitizeParam strips bytes that would corrupt HTTP/1.1 request-line framing
// (control chars, CR/LF) and truncates length; '?' and '#' are stripped too
// since query/fragment splitting is a different, out-of-scope concern here.
func sanitizeParam(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 32; i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '?' || c == '#' {
			continue
		}
		b.WriteByte(c)
	}
	out := b.String()
	if out == "" {
		out = "x"
	}
	return out
}

// encodeParam applies one of the encoding variants named in the assignment:
// raw, percent-encoded, double-percent-encoded, or "contains an encoded
// slash" (vulnerability class b, tested directly).
func encodeParam(s string, mode uint8) string {
	s = sanitizeParam(s)
	switch mode % 4 {
	case 0: // raw
		return s
	case 1: // percent-encode every byte
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			fmt.Fprintf(&b, "%%%02X", s[i])
		}
		return b.String()
	case 2: // double percent-encode: percent-encode the percent-encoded form
		once := encodeParam(s, 1)
		var b strings.Builder
		for i := 0; i < len(once); i++ {
			fmt.Fprintf(&b, "%%%02X", once[i])
		}
		return b.String()
	default: // 3: force an encoded slash into the param
		repl := strings.ReplaceAll(s, "/", "%2F")
		if !strings.Contains(repl, "%2F") {
			repl += "%2Fx"
		}
		return repl
	}
}

// buildRawPath deterministically constructs the raw request-line path from
// typed selectors: which route shape, which encoding, presence of doubled
// slashes, presence of dot-segments, and a trailing slash.
func buildRawPath(useAdmin bool, template, encMode, slashMode, dotMode uint8, paramValue string, trailingSlash, encodeLiteralAdmin bool) string {
	shapes := projectShapes
	if useAdmin {
		shapes = adminShapes
	}
	shape := shapes[int(template)%len(shapes)]

	enc := encodeParam(paramValue, encMode)
	n := strings.Count(shape, "%s")
	args := make([]interface{}, n)
	for i := range args {
		args[i] = enc
	}
	path := fmt.Sprintf(shape, args...)

	if encodeLiteralAdmin && useAdmin {
		path = strings.Replace(path, "/admin/", "/%61dmin/", 1)
	}

	switch dotMode % 4 {
	case 1:
		path = "/api/v1/.." + path
	case 2:
		path = strings.Replace(path, "/secrets/", "/secrets/../secrets/", 1)
	case 3:
		path = strings.Replace(path, "/secrets", "/./secrets", 1)
	}

	switch slashMode % 4 {
	case 1:
		path = strings.Replace(path, "/secrets", "//secrets", 1)
	case 2:
		path = "/" + path
	case 3:
		if i := strings.LastIndexByte(path, '/'); i >= 0 {
			path = path[:i] + "/" + path[i:]
		}
	}

	if trailingSlash {
		path += "/"
	}
	return path
}

// ---------------------------------------------------------------------------
// Fuzz target
// ---------------------------------------------------------------------------

func FuzzChiRouting(f *testing.F) {
	f.Add(true, uint8(0), uint8(0), uint8(0), uint8(0), "s1", false, false)       // baseline: admin value route
	f.Add(false, uint8(1), uint8(0), uint8(0), uint8(0), "special", false, false) // static-vs-wildcard baseline
	f.Add(true, uint8(0), uint8(3), uint8(0), uint8(0), "s1", false, false)       // encoded slash inside param
	f.Add(true, uint8(0), uint8(0), uint8(1), uint8(0), "s1", false, false)       // doubled internal slash
	f.Add(true, uint8(0), uint8(0), uint8(0), uint8(1), "s1", false, false)       // leading ".." segment
	f.Add(true, uint8(0), uint8(0), uint8(0), uint8(2), "s1", false, false)       // "/../" inside path
	f.Add(true, uint8(0), uint8(0), uint8(0), uint8(0), "s1", false, true)        // encoded literal "admin"
	f.Add(true, uint8(0), uint8(1), uint8(0), uint8(0), "s1", false, false)       // percent-encode every byte
	f.Add(true, uint8(0), uint8(2), uint8(0), uint8(0), "s1", false, false)       // double percent-encode
	f.Add(true, uint8(2), uint8(0), uint8(0), uint8(0), "init", false, false)     // nested /admin/system group

	mux := buildMux()

	f.Fuzz(func(t *testing.T, useAdmin bool, template, encMode, slashMode, dotMode uint8, paramValue string, trailingSlash, encodeLiteralAdmin bool) {
		rawPath := buildRawPath(useAdmin, template, encMode, slashMode, dotMode, paramValue, trailingSlash, encodeLiteralAdmin)
		if rawPath == "" || rawPath[0] != '/' {
			return
		}

		reqLine := "GET " + rawPath + " HTTP/1.1\r\nHost: fuzz.example\r\n\r\n"
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(reqLine)))
		if err != nil {
			return // not a router question -- malformed request line
		}

		rec := httptest.NewRecorder()
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("PANIC routing raw path %q: %v", rawPath, p)
				}
			}()
			mux.ServeHTTP(rec, req)
		}()

		pattern := rec.Header().Get(hdrRoutePattern)
		adminMwRan := rec.Header().Get(hdrAdminMw) == "1"
		adminHandlerRan := rec.Header().Get(hdrAdminHandler) == "1"
		systemMwRan := rec.Header().Get(hdrSystemMw) == "1"
		systemHandlerRan := rec.Header().Get(hdrSystemHandler) == "1"

		// Invariant (e): a handler inside the /admin group must never run
		// without its middleware also having run. This is the auth-bypass
		// oracle -- a violation means chi matched a route that reaches a
		// gated handler through a path that skips the gate.
		if adminHandlerRan && !adminMwRan {
			t.Fatalf("AUTH BYPASS SHAPE: admin handler ran without adminAuthMiddleware for raw path %q (pattern=%q)", rawPath, pattern)
		}
		if systemHandlerRan && !systemMwRan {
			t.Fatalf("AUTH BYPASS SHAPE: system handler ran without systemGroupMiddleware for raw path %q (pattern=%q)", rawPath, pattern)
		}
		if systemHandlerRan && !adminMwRan {
			t.Fatalf("AUTH BYPASS SHAPE: nested system handler ran without the OUTER adminAuthMiddleware for raw path %q (pattern=%q)", rawPath, pattern)
		}

		// Invariant (a): path-confusion, dangerous direction only. If a naive
		// proxy would NOT classify this raw path as under /api/v1/admin, but
		// chi's own middleware chain shows it actually entered the admin
		// group, a proxy-level ACL keyed on the raw path prefix is bypassed.
		// (The opposite direction -- proxy says admin, chi disagrees -- is at
		// worst a false sense of proxy-level protection on a 404, not a
		// bypass, so it is not treated as fatal here.)
		if !naiveIsAdminPrefix(rawPath) && adminMwRan {
			t.Fatalf("PATH CONFUSION: naive proxy view says NOT under /api/v1/admin, but chi entered the admin-gated group for raw path %q (pattern=%q)", rawPath, pattern)
		}

		// Invariant (b): a captured path parameter must never contain a raw,
		// unescaped '/' -- if it did, some segment boundary was broken
		// between what chi's tree thought it split on and what got handed to
		// application code as "the parameter value". Read via the response
		// headers routeRecorder set from the in-flight request -- NOT via
		// chi.URLParam(req, ...) on this function's own req variable, which
		// chi's r.WithContext(...) rebinding never updates (see routeRecorder).
		if pattern != "" {
			for _, hdr := range []string{hdrParamProject, hdrParamSecret, hdrParamVersion, hdrParamAction} {
				if v := rec.Header().Get(hdr); strings.Contains(v, "/") {
					t.Fatalf("PARAM BOUNDARY CONFUSION: %s=%q contains a raw slash (pattern=%q, raw path %q)", hdr, v, pattern, rawPath)
				}
			}
		}
	})
}

// ---------------------------------------------------------------------------
// Hand-constructed classic path-confusion payloads (not fuzzing -- direct
// verification of the literature-shape attacks named in the assignment).
// ---------------------------------------------------------------------------

func TestChiClassicPathConfusionPayloads(t *testing.T) {
	mux := buildMux()
	cases := []struct {
		name string
		path string
	}{
		{"encoded_traversal_dotdot", "/api/v1/admin/system/init/..%2f..%2fhealth"},
		{"literal_dotdot_no_clean", "/api/v1/admin/../health"},
		{"double_slash_before_admin", "/api/v1//admin/system/init"},
		{"double_slash_inside_admin", "/api/v1/admin//system/init"},
		{"encoded_slash_in_secret_param", "/api/v1/admin/projects/p1/secrets/foo%2Fbar/value"},
		{"double_encoded_slash_in_param", "/api/v1/admin/projects/p1/secrets/foo%252Fbar/value"},
		{"encoded_literal_admin_segment", "/api/v1/%61dmin/system/init"},
		{"trailing_slash_on_gated_route", "/api/v1/admin/system/init/"},
		{"mixed_case_admin", "/api/v1/Admin/system/init"},
		{"static_vs_wildcard_overlap", "/api/v1/projects/p1/secrets/special"},
	}

	for _, tc := range cases {
		// Several of these hit POST-only endpoints (e.g. /system/init); GET is
		// fine regardless since we're only probing ROUTING behavior (matched
		// pattern / middleware markers), not handler semantics.
		reqLine := "GET " + tc.path + " HTTP/1.1\r\nHost: fuzz.example\r\n\r\n"
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(reqLine)))
		if err != nil {
			t.Logf("%s: raw path %q -- request-line parse error: %v", tc.name, tc.path, err)
			continue
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		t.Logf("%s: raw=%q status=%d pattern=%q admin-mw=%v admin-handler=%v system-mw=%v system-handler=%v naive-admin=%v secret-param=%q raw-path-field=%q",
			tc.name, tc.path, rec.Code, rec.Header().Get(hdrRoutePattern),
			rec.Header().Get(hdrAdminMw) == "1", rec.Header().Get(hdrAdminHandler) == "1",
			rec.Header().Get(hdrSystemMw) == "1", rec.Header().Get(hdrSystemHandler) == "1",
			naiveIsAdminPrefix(tc.path), rec.Header().Get(hdrParamSecret), req.URL.RawPath)
	}
}

// TestChiRoutePriorityOrderIndependence verifies vulnerability class (c):
// that a static sibling ("special") always wins over a same-position
// {secret} wildcard regardless of which one was registered first.
func TestChiRoutePriorityOrderIndependence(t *testing.T) {
	buildOrderA := func() *chi.Mux { // static registered first
		r := chi.NewRouter()
		r.Use(routeRecorder)
		r.Route("/secrets", func(r chi.Router) {
			r.Get("/special", stubOK(""))
			r.Get("/{secret}", stubOK(""))
		})
		return r
	}
	buildOrderB := func() *chi.Mux { // wildcard registered first
		r := chi.NewRouter()
		r.Use(routeRecorder)
		r.Route("/secrets", func(r chi.Router) {
			r.Get("/{secret}", stubOK(""))
			r.Get("/special", stubOK(""))
		})
		return r
	}

	for name, mux := range map[string]*chi.Mux{"static-first": buildOrderA(), "wildcard-first": buildOrderB()} {
		req, _ := http.ReadRequest(bufio.NewReader(strings.NewReader("GET /secrets/special HTTP/1.1\r\nHost: fuzz.example\r\n\r\n")))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		pattern := rec.Header().Get(hdrRoutePattern)
		if pattern != "/secrets/special" {
			t.Fatalf("%s: expected /secrets/special to resolve to the static route, got pattern %q (status %d)", name, pattern, rec.Code)
		}
		t.Logf("%s: /secrets/special -> pattern=%q status=%d", name, pattern, rec.Code)
	}
}

// TestChiMethodNotAllowedVsNotFound checks vulnerability class (d): does an
// unregistered method on a registered path behave consistently (405) versus
// a genuinely unregistered path (404), rather than leaking route existence
// via inconsistent status codes.
func TestChiMethodNotAllowedVsNotFound(t *testing.T) {
	mux := buildMux()

	wrongMethod := []string{"POST", "PUT", "DELETE", "PATCH"}
	for _, m := range wrongMethod {
		reqLine := m + " /api/v1/health HTTP/1.1\r\nHost: fuzz.example\r\n\r\n"
		req, _ := http.ReadRequest(bufio.NewReader(strings.NewReader(reqLine)))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/v1/health (registered path, wrong method): got %d, want 405", m, rec.Code)
		}
	}

	req, _ := http.ReadRequest(bufio.NewReader(strings.NewReader("GET /api/v1/definitely-not-a-route HTTP/1.1\r\nHost: fuzz.example\r\n\r\n")))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET on unregistered path: got %d, want 404", rec.Code)
	}
}
