// prometheus_cardinality_test.go — cardinality-bound demonstration for
// Keyorix's HTTP-request Prometheus middleware.
//
// This is a deterministic structural test, not a byte-fuzzer: the security
// property under test ("an unauthenticated caller cannot make the metrics
// registry grow without bound") is about the SHAPE of many distinct calls,
// not about crashing a parser on one malformed input.
//
// Library / version under test (pinned to keyorix's own go.mod):
//
//	github.com/prometheus/client_golang v1.24.1
//	github.com/go-chi/chi/v5             v5.3.2
//
// Real Keyorix source mirrored here (this standalone module has no
// dependency on the keyorix module itself — see README.md: the rig only
// depends on the third-party libraries keyorix hands data to, never keyorix
// code directly):
//
//	server/middleware/metrics.go:28-103   (PrometheusMiddleware, httpRequestsTotal,
//	                                        httpRequestDuration, knownMethods,
//	                                        normalizeMethod)
//
// newMirrorPrometheusMiddleware below is a byte-for-byte behavioral copy of
// PrometheusMiddleware (server/middleware/metrics.go:42-85), parameterized on
// caller-supplied CounterVec/HistogramVec so each test run gets an isolated
// prometheus.Registry instead of colliding on the global DefaultRegisterer.
// The only intentional deviation: the real Observe(time.Since(start).Seconds())
// is replaced with Observe(0) here, since wall-clock duration is a metric
// VALUE, not a label, and has no bearing on the cardinality question this
// test asks. knownMethods/normalizeMethod (metrics.go:92-103) are copied
// verbatim.
//
// Threat model: net/http's ServeMux/http.Request accept ANY RFC-7230 token
// as a request method and ANY byte sequence as a request path. If Keyorix
// labelled its request-count/duration metrics with the raw method or the raw
// requested path, an unauthenticated caller could minc one (or more) new,
// permanent Prometheus time series per distinct value it chooses to send —
// classic unbounded-cardinality memory-exhaustion DoS against the metrics
// registry (WithLabelValues creates a series if absent, and it is never
// evicted). Keyorix's real code defends against exactly this:
//
//   - `route` is chi.RouteContext(r.Context()).RoutePattern() — the
//     compile-time ROUTE PATTERN chi matched (e.g. "/api/v1/secrets/{id}"),
//     not the literal requested path with the real {id} value substituted
//     in. Confirmed by reading go-chi/chi/v5's own source
//     (v5.3.2, chi/context.go, (*Context).RoutePattern): it joins
//     x.RoutePatterns, the pattern strings chi accumulates as IT matches
//     routes, never the actual path bytes. A request chi cannot route at
//     all (any unmatched path, e.g. every 404) yields RoutePatterns == nil,
//     RoutePattern() == "", which metrics.go:59-61 explicitly collapses to
//     the single literal string "unmatched".
//   - `method` is passed through knownMethods, a fixed 9-entry allow-list
//     of the standard HTTP methods (metrics.go:92-96); anything outside it
//     collapses to the single literal string "other" (normalizeMethod,
//     metrics.go:98-103).
//   - `status` is an http.StatusInternalServerError|ww.Status()|StatusOK
//     integer that only Keyorix's own handlers can produce (never
//     attacker-chosen text) — bounded by the small set of HTTP status codes
//     Keyorix's own handlers actually call WriteHeader with.
//
// This test drives the mirrored middleware, mounted on a REAL chi.Router
// with a small, fixed set of registered routes, with thousands of
// fuzzer-style DISTINCT attacker-chosen path segments, HTTP methods, and
// totally unroutable garbage paths — and asserts the resulting series count
// stays a small constant bounded by (routes+1)x(known-methods+1), not by the
// number of distinct inputs sent. That would NOT hold if `route` were the
// raw path or `method` were the raw method string.
package libsfuzz

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// knownMethodsMirror / normalizeMethodMirror are a verbatim copy of
// server/middleware/metrics.go:92-103.
var knownMethodsMirror = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true,
	http.MethodDelete: true, http.MethodHead: true, http.MethodOptions: true,
	http.MethodConnect: true, http.MethodTrace: true,
}

func normalizeMethodMirror(m string) string {
	if knownMethodsMirror[m] {
		return m
	}
	return "other"
}

// newMirrorPrometheusMiddleware mirrors server/middleware/metrics.go:42-85
// (PrometheusMiddleware) behaviorally: same route/method/status derivation,
// same "unmatched" collapse, same panic-safe defer+recover+re-panic shape.
// Parameterized on the CounterVec/HistogramVec so tests can use an isolated
// registry instead of prometheus.DefaultRegisterer.
func newMirrorPrometheusMiddleware(reqs *prometheus.CounterVec, dur *prometheus.HistogramVec) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)

			defer func() {
				route := chi.RouteContext(r.Context()).RoutePattern()
				if route == "" {
					route = "unmatched"
				}
				panicVal := recover()
				var status int
				switch {
				case panicVal != nil:
					status = http.StatusInternalServerError
				case ww.Status() == 0:
					status = http.StatusOK
				default:
					status = ww.Status()
				}
				method := normalizeMethodMirror(r.Method)
				reqs.WithLabelValues(method, route, strconv.Itoa(status)).Inc()
				dur.WithLabelValues(method, route).Observe(0) // duration is a value, not a label; irrelevant to cardinality
				if panicVal != nil {
					panic(panicVal)
				}
			}()

			next.ServeHTTP(ww, r)
		})
	}
}

// newMirrorRouter builds a chi.Router with a small, fixed set of routes —
// the same shape as keyorix's real HTTP surface: some routes carry a path
// parameter (the {id} case the whole cardinality question is about).
func newMirrorRouter(reqs *prometheus.CounterVec, dur *prometheus.HistogramVec) http.Handler {
	r := chi.NewRouter()
	r.Use(newMirrorPrometheusMiddleware(reqs, dur))
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	r.Get("/api/v1/secrets/{id}", ok)
	r.Get("/api/v1/projects/{projectID}/secrets", ok)
	r.Post("/api/v1/secrets", ok)
	return r
}

// TestPrometheusMiddleware_RouteLabelStaysBoundedUnderAttackerChosenPaths is
// the cardinality-demonstration test. It sends a large number of DISTINCT,
// attacker-chosen path segments and HTTP methods through the real chi router
// + mirrored middleware, and asserts the resulting Prometheus series count
// is a small constant, not proportional to the number of distinct inputs.
func TestPrometheusMiddleware_RouteLabelStaysBoundedUnderAttackerChosenPaths(t *testing.T) {
	reqs := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "test_keyorix_http_requests_total",
		Help: "mirror of keyorix_http_requests_total for cardinality testing",
	}, []string{"method", "route", "status"})
	dur := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "test_keyorix_http_request_duration_seconds",
		Help: "mirror of keyorix_http_request_duration_seconds for cardinality testing",
	}, []string{"method", "route"})

	handler := newMirrorRouter(reqs, dur)
	srv := httptest.NewServer(handler)
	defer srv.Close()
	client := srv.Client()

	rng := rand.New(rand.NewSource(1))

	const (
		numDistinctSecretIDs   = 4000 // hits the registered "{id}" route with a unique attacker-chosen value each time
		numDistinctUnroutable  = 4000 // hits no registered route at all (arbitrary garbage paths -> 404 -> "unmatched")
		numDistinctBogusMethod = 2000 // uses a unique, non-standard HTTP method token each time
	)
	totalDistinctInputs := numDistinctSecretIDs + numDistinctUnroutable + numDistinctBogusMethod

	randToken := func(n int) string {
		const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~"
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}

	// 1. Distinct attacker-chosen {id} values against the SAME registered route.
	for i := 0; i < numDistinctSecretIDs; i++ {
		id := fmt.Sprintf("%s-%d", randToken(24), i) // guaranteed-unique per iteration
		resp, err := client.Get(srv.URL + "/api/v1/secrets/" + id)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		resp.Body.Close()
	}

	// 2. Distinct, totally unroutable garbage paths (no route matches -> 404).
	for i := 0; i < numDistinctUnroutable; i++ {
		path := "/" + randToken(32) + fmt.Sprintf("/%d", i) // guaranteed-unique, guaranteed unregistered
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("unroutable request %d: %v", i, err)
		}
		resp.Body.Close()
	}

	// 3. Distinct, non-standard HTTP methods against a real route.
	for i := 0; i < numDistinctBogusMethod; i++ {
		method := fmt.Sprintf("X-%s-%d", randToken(8), i) // guaranteed-unique bogus verb
		req, err := http.NewRequest(method, srv.URL+"/api/v1/secrets", nil)
		if err != nil {
			t.Fatalf("building bogus-method request %d: %v", i, err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("bogus-method request %d: %v", i, err)
		}
		resp.Body.Close()
	}

	seriesCount := testutil.CollectAndCount(reqs)

	// Upper bound: (3 registered routes + "unmatched") x (9 known methods + "other") x
	// (however many distinct status codes Keyorix's own handlers actually produced).
	// In this harness only 200 (ok handler), 404 (unroutable), and 405 (bogus method
	// against a route that only registers GET/POST) ever occur, so the true ceiling
	// is far smaller than that product — but even the loose product bound
	// (4 routes x 10 methods x 3 statuses = 120) is three orders of magnitude below
	// totalDistinctInputs.
	const looseUpperBound = 4 * 10 * 3

	t.Logf("sent %d requests with pairwise-distinct attacker-controlled inputs (path/method); "+
		"resulting Prometheus series count = %d", totalDistinctInputs, seriesCount)

	if seriesCount > looseUpperBound {
		t.Fatalf("cardinality explosion: %d distinct attacker inputs produced %d distinct "+
			"time series (loose upper bound %d) — route/method labels are not properly bounded",
			totalDistinctInputs, seriesCount, looseUpperBound)
	}
	if seriesCount >= totalDistinctInputs {
		t.Fatalf("series count (%d) did not stay bounded relative to distinct input count (%d)",
			seriesCount, totalDistinctInputs)
	}
}

// TestPrometheusMiddleware_UnmatchedRouteCollapsesToSingleLabel is a small,
// direct unit check on the specific "unmatched" collapse
// (server/middleware/metrics.go:56-61): many distinct unroutable paths must
// all resolve to the exact same route label value, not merely "some small
// number" of them.
func TestPrometheusMiddleware_UnmatchedRouteCollapsesToSingleLabel(t *testing.T) {
	reqs := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "test_keyorix_http_requests_total_unmatched",
		Help: "mirror for the unmatched-collapse check",
	}, []string{"method", "route", "status"})
	dur := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "test_keyorix_http_request_duration_seconds_unmatched",
		Help: "mirror for the unmatched-collapse check",
	}, []string{"method", "route"})

	handler := newMirrorRouter(reqs, dur)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	rng := rand.New(rand.NewSource(2))
	randToken := func(n int) string {
		const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}

	for i := 0; i < 500; i++ {
		resp, err := srv.Client().Get(srv.URL + "/" + randToken(40) + fmt.Sprintf("-%d", i))
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		resp.Body.Close()
	}

	got := testutil.ToFloat64(reqs.WithLabelValues("GET", "unmatched", "404"))
	if got != 500 {
		t.Fatalf("expected exactly 500 counts on the single {GET,unmatched,404} series, got %v", got)
	}
	// Only one series should exist for the entire unmatched-path sweep.
	if n := testutil.CollectAndCount(reqs); n != 1 {
		t.Fatalf("expected exactly 1 time series for 500 distinct unroutable paths, got %d", n)
	}
}
