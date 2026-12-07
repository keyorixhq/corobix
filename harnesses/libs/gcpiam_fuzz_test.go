// gcpiam_fuzz_test.go — fuzzes the GCP IAM Admin ("iam/v1") and IAM
// Credentials ("iamcredentials/v1") REST response surfaces that keyorix's
// mirrored gcp.go/gcpsa.go logic (gcpiam_mirror.go) consumes, via an
// IN-MEMORY http.RoundTripper standing in for Google's endpoint and the REAL
// google.golang.org/api generated clients (pinned to keyorix's go.mod
// version, v0.297.0) wired to it with option.WithHTTPClient +
// option.WithoutAuthentication + option.WithEndpoint.
//
// NOTE on transport: keyorix's own tests for this same code
// (internal/rotation/coverage_test.go:47-58, internal/dynamic/dynamic_s3_test.go:
// 1048-1050) use httptest.NewServer, a REAL loopback TCP listener. This
// harness deliberately does NOT — a native Go fuzz run opens one fresh
// connection per iteration across GOMAXPROCS workers, and at the exec/sec
// rates this harness reaches (hundreds to low thousands/sec observed) that
// approach exhausts ephemeral ports / piles up TIME_WAIT entries on the host
// fast enough to disrupt other processes' networking (confirmed operationally
// during this same session across concurrent agents). Instead, localRoundTripper
// below calls the fake handler directly via httptest.NewRecorder() — no
// socket, no listener, no fd — so throughput is bounded only by CPU.
//
// Two invariants under test, both drawn from the "empty response treated as
// success" bug class already found and fixed in this campaign for
// AWS/Azure Secrets Manager connectors (docs/fuzzing-catches-ledger.md,
// 2026-09-20, PR #1956):
//
//  1. FuzzGCPServiceAccountKeyCreateResponse: an empty/missing PrivateKeyData
//     in a Keys.Create response must never be treated as a successful key
//     rotation (internal/rotation/gcpsa.go:120-122 already guards this —
//     expected result: CLEAN).
//  2. FuzzGCPGenerateAccessTokenResponse: an empty/missing AccessToken in a
//     GenerateAccessToken response must never be treated as a successfully
//     issued dynamic-secret credential. internal/dynamic/gcp.go has NO such
//     guard (confirmed by direct source read of gcp.go:90-104 and by tracing
//     every caller up to internal/core/dynamic_secrets.go:560 and the
//     HTTP/gRPC lease-issue handlers — none check Fields for emptiness).
//     Expected result: this target demonstrates a REAL, currently-unmitigated
//     defect in keyorix's own code.
package libsfuzz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	iam "google.golang.org/api/iam/v1"
	iamcredentials "google.golang.org/api/iamcredentials/v1"
	"google.golang.org/api/option"
)

// fakeIAMEndpoint is a placeholder base URL for the generated clients' request
// construction. localRoundTripper never dials it — it intercepts every
// request in-process — so it does not need to resolve or be reachable.
const fakeIAMEndpoint = "http://fake-iam.invalid/"

// localRoundTripper is an http.RoundTripper that serves requests directly
// against an in-memory http.Handler via httptest.NewRecorder(), with no real
// socket, listener, or file descriptor involved. This is what keeps a
// hundreds-to-thousands-of-execs/sec fuzz run from exhausting host ephemeral
// ports the way a fresh httptest.NewServer connection per iteration would.
type localRoundTripper struct{ handler http.Handler }

func (rt *localRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func localHTTPClient(handler http.Handler) *http.Client {
	return &http.Client{Transport: &localRoundTripper{handler: handler}}
}

// clampHTTPStatusGCPIAM maps an arbitrary fuzzed byte onto a plausible HTTP status
// range, keeping some concentration on codes an IAM Admin/Credentials
// endpoint actually returns (200/400/403/404/429/500/503) while still
// letting the fuzzer explore the full valid range.
func clampHTTPStatusGCPIAM(b byte) int {
	switch b % 8 {
	case 0:
		return http.StatusOK
	case 1:
		return http.StatusBadRequest
	case 2:
		return http.StatusForbidden
	case 3:
		return http.StatusNotFound
	case 4:
		return http.StatusTooManyRequests
	case 5:
		return http.StatusInternalServerError
	case 6:
		return http.StatusServiceUnavailable
	default:
		// Full-range exploration for anything else the generated client
		// might special-case (1xx, 3xx, out-of-band 5xx, etc).
		return 100 + int(b)%500
	}
}

// newFakeIAMKeyService builds an *iam.Service wired to an in-memory handler
// (via localRoundTripper, no real socket) that dispatches by method+path
// suffix — the same dispatch shape as keyorix's own newFakeIAMService helper
// (internal/rotation/coverage_test.go:47-58), just without the TCP listener.
func newFakeIAMKeyService(t *testing.T, listBody string, createStatus int, createBody []byte) *iam.Service {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/keys"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(listBody))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/keys"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(createStatus)
			_, _ = w.Write(createBody)
		case r.Method == http.MethodDelete:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	svc, err := iam.NewService(
		context.Background(),
		option.WithHTTPClient(localHTTPClient(handler)),
		option.WithoutAuthentication(),
		option.WithEndpoint(fakeIAMEndpoint),
	)
	if err != nil {
		t.Fatalf("iam.NewService: %v", err)
	}
	return svc
}

// newFakeIAMCredentialsService builds an *iamcredentials.Service wired to an
// in-memory handler (via localRoundTripper, no real socket) returning a
// single fixed status+body for every request — the same fixed-response shape
// as keyorix's own TestRealGCPMinter_MintAccessToken_* pattern
// (internal/dynamic/dynamic_s3_test.go:1040-1079), just without the TCP
// listener.
func newFakeIAMCredentialsService(t *testing.T, status int, body []byte) *iamcredentials.Service {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})
	svc, err := iamcredentials.NewService(
		context.Background(),
		option.WithHTTPClient(localHTTPClient(handler)),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("iamcredentials.NewService: %v", err)
	}
	svc.BasePath = fakeIAMEndpoint
	return svc
}

// ---------------------------------------------------------------------------
// 1. Keys.Create response -> mirrorGenerateUpstream (gcpsa.go rotation path)
// ---------------------------------------------------------------------------

func FuzzGCPServiceAccountKeyCreateResponse(f *testing.F) {
	// Positive control: a real, valid, non-empty key -> must succeed with
	// non-empty keyJSON.
	f.Add(http.StatusOK, []byte(`{"name":"projects/-/serviceAccounts/sa/keys/k1","privateKeyData":"eyJ0eXBlIjoic2VydmljZV9hY2NvdW50In0="}`))
	// The exact bug class under test: empty PrivateKeyData field.
	f.Add(http.StatusOK, []byte(`{"name":"projects/-/serviceAccounts/sa/keys/k1","privateKeyData":""}`))
	// Missing PrivateKeyData field entirely.
	f.Add(http.StatusOK, []byte(`{"name":"projects/-/serviceAccounts/sa/keys/k1"}`))
	// Empty object.
	f.Add(http.StatusOK, []byte(`{}`))
	// Non-2xx with a plausible error body.
	f.Add(http.StatusForbidden, []byte(`{"error":{"code":403,"message":"permission denied"}}`))
	// Malformed / truncated JSON.
	f.Add(http.StatusOK, []byte(`{"privateKeyData":`))
	f.Add(http.StatusOK, []byte(`not json at all`))
	// A "name" field that plainly does not correspond to the requested
	// service account — checks whether a confused-response name is ever
	// trusted for anything security-relevant (it is not: GenerateUpstream
	// discards the returned name entirely, gcpsa.go:116).
	f.Add(http.StatusOK, []byte(`{"name":"projects/-/serviceAccounts/OTHER-ACCOUNT/keys/evil","privateKeyData":"eyJ0eXBlIjoic2VydmljZV9hY2NvdW50In0="}`))
	// privateKeyData that is present but not valid base64 (decode-error path).
	f.Add(http.StatusOK, []byte(`{"name":"projects/-/serviceAccounts/sa/keys/k1","privateKeyData":"!!!not-b64!!!"}`))

	f.Fuzz(func(t *testing.T, statusSeed int, body []byte) {
		status := clampHTTPStatusGCPIAM(byte(statusSeed))
		svc := newFakeIAMKeyService(t, `{"keys":[]}`, status, body)

		cl := &mirrorGCPIAMClient{svc: svc}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		keyJSON, err := mirrorGenerateUpstream(ctx, cl, "sa@test-project.iam.gserviceaccount.com")

		if err == nil && keyJSON == "" {
			t.Fatalf("mirrorGenerateUpstream reported success (nil error) with EMPTY key material for status=%d body=%q — an empty/missing PrivateKeyData must never be treated as a successful rotation", status, body)
		}

		// PartialRotationError also carries key material and must never be
		// nil-with-empty either (defensive: exercises the type assertion
		// path without changing the primary invariant above).
		if pe, ok := err.(*mirrorPartialRotationError); ok {
			_ = pe.Value // reachable; no additional invariant asserted here
		}
	})
}

// ---------------------------------------------------------------------------
// 2. GenerateAccessToken response -> mirrorGCPIssueFields (gcp.go Issue path)
// ---------------------------------------------------------------------------

func FuzzGCPGenerateAccessTokenResponse(f *testing.F) {
	// Positive control: a real, valid, non-empty token -> must succeed with
	// a non-empty access_token field.
	f.Add(http.StatusOK, []byte(`{"accessToken":"ya29.valid-token","expireTime":"2030-01-01T00:00:00Z"}`))
	// NOTE: three known-failing seeds (empty accessToken, missing accessToken,
	// empty object) are deliberately NOT added here, mirroring this campaign's
	// standing convention (see e.g. the pgx/xrv/i18n/awskms harnesses): go
	// test ./... replays every f.Add seed as an ordinary subtest, so a
	// hardcoded failing seed would permanently red the whole module's test
	// suite for a finding that's already pinned safely elsewhere. This exact
	// bug is recorded deterministically and safely by
	// TestMirrorGCPIssueFields_EmptyAccessTokenAcceptedAsSuccess_KnownGap
	// below instead. The fuzzer independently rediscovers this class from the
	// non-crashing seeds alone within its first handful of executions.
	// Non-2xx with a plausible error body (must produce a client error).
	f.Add(http.StatusForbidden, []byte(`{"error":{"code":403,"message":"permission denied"}}`))
	// Malformed / truncated JSON.
	f.Add(http.StatusOK, []byte(`{"accessToken":`))
	f.Add(http.StatusOK, []byte(`garbage`))
	// Whitespace-only token — not "empty" by a naive len()==0 check but
	// equally useless as a bearer credential.
	f.Add(http.StatusOK, []byte(`{"accessToken":"   ","expireTime":"2030-01-01T00:00:00Z"}`))

	f.Fuzz(func(t *testing.T, statusSeed int, body []byte) {
		status := clampHTTPStatusGCPIAM(byte(statusSeed))
		svc := newFakeIAMCredentialsService(t, status, body)

		minter := &mirrorRealGCPMinter{svc: svc}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		fields, err := mirrorGCPIssueFields(ctx, minter, "sa@test-project.iam.gserviceaccount.com", nil, time.Hour)

		if err == nil {
			tok, ok := fields["access_token"]
			if !ok || tok == "" {
				t.Fatalf("mirrorGCPIssueFields reported a SUCCESSFUL credential issuance (nil error) with an empty/missing access_token for status=%d body=%q fields=%v — this reproduces a real, unmitigated gap in internal/dynamic/gcp.go: GCPEngine.Issue never checks the minted token for emptiness before returning it as a live dynamic-secret credential (confirmed no downstream check exists in internal/core/dynamic_secrets.go or the HTTP/gRPC lease-issue handlers)", status, body, fields)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// Direct unit-level demonstration (not a fuzz target): pins the exact
// production-shaped response that trips the gap above, independent of the
// fuzzer ever finding it, so the finding stands on its own without relying
// on a corpus replay.
// ---------------------------------------------------------------------------

func TestMirrorGCPIssueFields_EmptyAccessTokenAcceptedAsSuccess_KnownGap(t *testing.T) {
	svc := newFakeIAMCredentialsService(t, http.StatusOK, []byte(`{"accessToken":"","expireTime":"2030-01-01T00:00:00Z"}`))

	minter := &mirrorRealGCPMinter{svc: svc}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fields, err := mirrorGCPIssueFields(ctx, minter, "sa@test-project.iam.gserviceaccount.com", nil, time.Hour)
	if err != nil {
		t.Fatalf("expected the (buggy) mirrored code to report success on an empty AccessToken, got error: %v", err)
	}
	if fields["access_token"] != "" {
		t.Fatalf("expected the reproduced gap (empty access_token silently accepted); got non-empty %q — has the real gcp.go been fixed? if so this test (and the fuzz target above) should be updated to assert the fix instead", fields["access_token"])
	}
	t.Logf("CONFIRMED GAP: Issue succeeded (err=nil) with fields=%v — an empty GCP access token is currently accepted as a valid, storable dynamic-secret credential", fields)
}
