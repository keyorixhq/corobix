// Tier-2 breadth pass, folded into the tier-3 chi campaign per coordinator
// request: (1) does chi's handling of the query string interact
// unexpectedly with path routing/param extraction, and (2) keyorix DOES use
// chi.Mount (indirectly, via chi.Router.Route -- Route is a documented
// shorthand for "build a fresh sub-router, then Mount it", mux.go:278-286)
// 18 times in server/http/router.go, nested up to 2 levels deep
// (/api/v1/admin/system/...) -- so the Mount boundary questions (context
// propagation, path-prefix stripping, NotFound/MethodNotAllowed bypass) are
// concretely reachable, not hypothetical.
//
// These are deterministic tests, not fuzz targets: the questions asked are
// about a specific mechanism's boundary behavior, not an open-ended input
// space, and http.ReadRequest + httptest.NewRecorder (in-memory, no socket)
// is enough to answer them directly.
package libsfuzz

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// buildNestedMountMux mirrors keyorix's real nesting shape: server/http/
// router.go registers r.Route("/system", ...) inside other route groups
// (e.g. the /admin family), and separately keyorix's registerWebUI calls
// r.NotFound(...) on the TOP-LEVEL router AFTER all r.Route()/r.Mount()
// calls have already run (registerWebUI is called near the very end of
// NewRouter, router.go:2245-2251) -- exactly the shape reproduced here.
func buildNestedMountMux() (*chi.Mux, *int) {
	notFoundHits := 0
	top := chi.NewRouter()

	top.Route("/api/v1/admin", func(r chi.Router) {
		r.Get("/projects/{id}/secrets/{secret}/value", func(w http.ResponseWriter, req *http.Request) {
			w.WriteHeader(http.StatusOK)
		})

		// A second level of nesting, matching router.go's own
		// r.Route("/system", ...) pattern used inside other groups.
		r.Route("/system", func(r chi.Router) {
			r.Post("/init", func(w http.ResponseWriter, req *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			r.Get("/{action}", func(w http.ResponseWriter, req *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
		})
	})

	// Set AFTER both Route() calls above -- like registerWebUI's real call
	// order -- so this exercises Mux.NotFound's updateSubRoutes propagation
	// path (mux.go:213-218), not just Mount's propagate-at-mount-time path
	// (mux.go:307-313).
	top.NotFound(func(w http.ResponseWriter, req *http.Request) {
		notFoundHits++
		w.Header().Set("X-NotFound-Handler", "top-level")
		w.WriteHeader(http.StatusNotFound)
	})

	return top, &notFoundHits
}

func doGet(mx *chi.Mux, rawPath string) *httptest.ResponseRecorder {
	reqLine := "GET " + rawPath + " HTTP/1.1\r\nHost: fuzz.example\r\n\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(reqLine)))
	if err != nil {
		panic(err) // caller passes only well-formed raw paths
	}
	rec := httptest.NewRecorder()
	mx.ServeHTTP(rec, req)
	return rec
}

// TestChiMountNotFoundPropagatesThroughNestedSubrouters answers the
// coordinator's Mount-boundary question directly: an unmatched path two
// Mount levels deep (/api/v1/admin/system/...) must still reach the
// TOP-LEVEL custom NotFound handler, not some subrouter's silent default
// http.NotFound -- a subrouter falling back to the chi package default
// would be a genuine bypass of keyorix's #214 fix (any backend-route-family
// typo must get a JSON 404, never silently succeed or behave differently).
func TestChiMountNotFoundPropagatesThroughNestedSubrouters(t *testing.T) {
	mx, hits := buildNestedMountMux()

	// Two segments after /system/ -- matches neither "/init" nor the
	// single-segment "/{action}", so this must fall through BOTH mount
	// levels to the top-level NotFound.
	rec := doGet(mx, "/api/v1/admin/system/foo/bar")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	if rec.Header().Get("X-NotFound-Handler") != "top-level" {
		t.Fatalf("nested-mount 404 did not reach the top-level NotFound handler (header missing) -- got headers: %v", rec.Header())
	}
	if *hits != 1 {
		t.Fatalf("expected top-level NotFound to fire exactly once, got %d", *hits)
	}
}

// TestChiMountMethodNotAllowedDoesNotLeakSiblingMethods confirms a
// nested mount's 405 Allow header lists only the methods actually
// registered at THAT node (GET /{action}, POST /init both live under
// /system/init), not methods from an unrelated sibling subtree
// (/projects/{id}/secrets/{secret}/value only supports GET, registered
// under a DIFFERENT node) -- a leak here would be an information-disclosure-
// via-405 class bug, mirroring the black-box pass's 404-vs-405 check but at
// the Mount-boundary aggregation layer specifically.
func TestChiMountMethodNotAllowedDoesNotLeakSiblingMethods(t *testing.T) {
	mx, _ := buildNestedMountMux()

	reqLine := "DELETE /api/v1/admin/system/init HTTP/1.1\r\nHost: fuzz.example\r\n\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(reqLine)))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mx.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for DELETE /system/init, got %d", rec.Code)
	}
	allow := rec.Header().Values("Allow")
	t.Logf("Allow header for DELETE /api/v1/admin/system/init: %v", allow)
	for _, m := range allow {
		if m == http.MethodGet {
			continue // GET /{action} also matches /init positionally... see below
		}
		if m != http.MethodPost {
			t.Fatalf("Allow header leaked an unexpected method %q (sibling-subtree leak?): %v", m, allow)
		}
	}
}

// TestChiQueryStringNeverAffectsRouting answers the coordinator's first
// question directly: net/http's URL parsing splits the query string off
// BEFORE chi ever sees the path (both r.URL.Path and r.URL.RawPath are
// query-free by the time chi.Mux.routeHTTP reads them, mux.go:451-462), so
// no content in the query string -- however path-like it looks -- can
// influence which route matches or what a captured param's value is.
func TestChiQueryStringNeverAffectsRouting(t *testing.T) {
	mx := chi.NewRouter()
	mx.Get("/items/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Param-Id", chi.URLParam(r, "id"))
		w.Header().Set("X-Route-Pattern", chi.RouteContext(r.Context()).RoutePattern())
		w.WriteHeader(http.StatusOK)
	})

	// A query string that is itself shaped like a sensitive path -- if
	// chi's routing were somehow influenced by raw request-line bytes past
	// the '?', this would be the case that would show it.
	rec := doGet(mx, "/items/42?x=/api/v1/admin&y=../../etc/passwd")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("X-Param-Id"); got != "42" {
		t.Fatalf("query string leaked into the captured param: id=%q, want \"42\"", got)
	}
	if got := rec.Header().Get("X-Route-Pattern"); got != "/items/{id}" {
		t.Fatalf("query string affected the matched route pattern: got %q", got)
	}
}

// TestChiEncodedQuestionMarkIsNotATreatedAsQueryDelimiter closes the
// adjacent, easy-to-conflate question: an ENCODED question mark (%3F)
// embedded in a path segment is NOT a query delimiter (only a literal,
// unescaped '?' on the wire splits the query string -- net/url applies that
// split before any percent-decoding), so it must remain part of the ROUTED
// path either way, and never contribute to a query string.
//
// It also surfaces a nuance on the prior pass's "chi.URLParam returns the
// undecoded value" finding: whether RawPath (and therefore the undecoded
// form) is used is CHARACTER-SPECIFIC, not a blanket "any percent-encoding
// survives" rule. net/url populates RawPath only when re-escaping the
// decoded Path would NOT reproduce the original wire bytes
// (net/url.URL.EscapedPath). For %2F ("/"), re-escaping a decoded '/'
// yields a literal '/', never "%2F" -- lossy -- so RawPath is retained and
// chi's captured param stays undecoded ("a%2Fb"), matching the prior pass's
// finding verbatim. For %3F ("?"), re-escaping a decoded '?' WITHIN A PATH
// SEGMENT must always re-encode it back to "%3F" (a literal '?' there would
// be ambiguous with a query delimiter) -- lossless -- so RawPath is left
// empty and chi legitimately routes on the DECODED Path ("a?b"). Verified
// empirically below, not assumed.
func TestChiEncodedQuestionMarkIsNotATreatedAsQueryDelimiter(t *testing.T) {
	mx := chi.NewRouter()
	mx.Get("/files/{name}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Param-Name", chi.URLParam(r, "name"))
		w.WriteHeader(http.StatusOK)
	})

	// Encoded '/' (%2F): lossy to re-escape -> RawPath retained -> chi
	// captures the undecoded literal, matching the prior pass's finding.
	recSlash := doGet(mx, "/files/a%2Fb")
	if recSlash.Code != http.StatusOK {
		t.Fatalf("expected 200 for encoded %%2F path, got %d", recSlash.Code)
	}
	if got := recSlash.Header().Get("X-Param-Name"); got != "a%2Fb" {
		t.Fatalf("encoded / was mishandled: name=%q, want \"a%%2Fb\" (undecoded, RawPath-preferring)", got)
	}

	// Encoded '?' (%3F): lossless to re-escape -> RawPath left empty ->
	// chi legitimately routes on the DECODED Path, and still treats it as
	// ordinary path bytes, never a query delimiter.
	recQmark := doGet(mx, "/files/a%3Fb")
	if recQmark.Code != http.StatusOK {
		t.Fatalf("expected 200 for encoded %%3F path, got %d", recQmark.Code)
	}
	if got := recQmark.Header().Get("X-Param-Name"); got != "a?b" {
		t.Fatalf("encoded ? was mishandled: name=%q, want \"a?b\" (decoded Path, RawPath not needed here)", got)
	}

	// Literal, unescaped '?': net/url MUST split this into Path + RawQuery
	// before chi ever sees it.
	reqLine := "GET /files/a?b=c HTTP/1.1\r\nHost: fuzz.example\r\n\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(reqLine)))
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.RawQuery != "b=c" {
		t.Fatalf("net/url did not split the literal '?' into RawQuery: got RawQuery=%q", req.URL.RawQuery)
	}
	recLiteral := httptest.NewRecorder()
	mx.ServeHTTP(recLiteral, req)
	if recLiteral.Code != http.StatusOK {
		t.Fatalf("expected 200 for literal ? path, got %d", recLiteral.Code)
	}
	if got := recLiteral.Header().Get("X-Param-Name"); got != "a" {
		t.Fatalf("literal '?' query string leaked into the routed param: name=%q, want \"a\"", got)
	}
}
