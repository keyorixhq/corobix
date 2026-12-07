// gcpsm_fuzz_test.go — response-parsing fuzz targets for
// cloud.google.com/go/secretmanager/apiv1, pinned to keyorix's exact go.mod
// version (cloud.google.com/go/secretmanager v1.21.0, keyorix go.mod:7).
//
// SCOPE AND TRUST MODEL (read this before the code below)
//
// Real keyorix call sites (confirmed via grep, not guessed):
//   - internal/connect/gcpsm.go          (GCPSecretManagerConnector.GetSecret —
//     read-through connector, ADR-082/confused-deputy project pinning, #431)
//   - internal/cli/secret/source_gcp.go  (gcpClientAdapter.accessLatest — CLI
//     bulk import via collectGCP)
//
// Endpoint-override determination (the crux question this pass was asked to
// investigate honestly, mirroring the AWS SDK pass's own investigation):
// keyorix's OWN code contains ZERO references to option.WithEndpoint or any
// config field for a custom GCP endpoint — both call sites build their client
// with a bare `secretmanager.NewClient(ctx)`, no options at all
// (gcpsm.go:91, source_gcp.go:38). So unlike AWS's AWS_ENDPOINT_URL, there is
// no keyorix-reachable code path that plumbs an operator-supplied endpoint
// through to this SDK.
//
// The SDK itself DOES have an env-var-driven override surface analogous in
// shape to AWS_ENDPOINT_URL: GOOGLE_CLOUD_UNIVERSE_DOMAIN
// (google.golang.org/api@v0.297.0/internal/settings.go:255,
// DialSettings.GetUniverseDomain — "2. A non-empty environment variable
// GOOGLE_CLOUD_UNIVERSE_DOMAIN"), which feeds
// internaloption.WithDefaultEndpointTemplate("secretmanager.UNIVERSE_DOMAIN:443")
// (secretmanager/apiv1/secret_manager_client.go:73) to change the actual dial
// target. BUT — and this is the material difference from the AWS case — the
// auth library independently validates the resolved client universe domain
// against the universe domain embedded in the ACTUAL CREDENTIALS being used
// before ever dialing:
//
//	cloud.google.com/go/auth@v0.16.5/grpctransport/grpctransport.go:420
//	  transport.ValidateUniverseDomain(c.getClientUniverseDomain(), credentialsUniverseDomain)
//	cloud.google.com/go/auth@v0.16.5/internal/transport/transport.go:72-82
//	  returns a hard error ("the configured universe domain (%q) does not
//	  match the universe domain found in the credentials (%q)") on mismatch.
//
// Standard ADC credentials (gcloud auth, workload identity, a normal service
// account JSON key) report universe domain "googleapis.com". An operator who
// can only set GOOGLE_CLOUD_UNIVERSE_DOMAIN (without ALSO controlling the
// credential material's own embedded universe_domain field) gets a hard
// failure, not a silent redirect to an attacker endpoint. Reaching an actual
// redirect requires controlling the credential file too — at which point the
// attacker already has a much larger compromise than "can set one env var."
// CONCLUSION: unlike AWS_ENDPOINT_URL for the sibling AWS KMS/Secrets Manager
// pass, this SDK's env-var endpoint-override surface does NOT, on its own,
// weaken the "always-trusted GCP infrastructure" assumption for keyorix's
// deployment shape. This was verified by reading the actual validation code,
// not assumed from the AWS precedent.
//
// CRC32C verification: secretmanagerpb.SecretPayload.DataCrc32C
// (secretmanagerpb/resources.pb.go:1132) exists on the wire, but grepping the
// full generated client (secret_manager_client.go, all ~2000 lines) for
// "crc32"/"Crc32" finds NOTHING outside the pb struct/getter definitions
// themselves — the SDK never computes or compares it. Neither keyorix call
// site references DataCrc32C either. A response whose Data does not match its
// own declared DataCrc32C is silently accepted end to end. This is a genuine,
// confirmed integrity gap, scoped LOW: over a real, TLS-protected GCP
// endpoint this is defense-in-depth only (TLS already protects wire
// integrity); Google's own docs position CRC32C verification as an
// opt-in caller responsibility, not an SDK guarantee.
//
// WHY A MIRROR, NOT AN IMPORT: internal/connect and internal/cli/secret are
// both under keyorix's internal/ tree, unimportable from a separate module.
// The functions below are faithful, line-cited reproductions of the real
// logic (as of keyorix commit 793fe8db, this pass's target commit — gcpsm.go
// last touched at e49778a5fdc5c48a2800c87493c31b53cb956d9d, source_gcp.go at
// 45ae4bbe1b1376d25c1428415acdddf57e4625c7) so this harness exercises the
// ACTUAL calling-code behavior over a REAL gRPC wire round trip (a real
// grpc.Server implementing secretmanagerpb.SecretManagerServiceServer, real
// protobuf marshal/unmarshal, a real *secretmanager.Client — only the
// backing net.Listener is local), not a hypothetical stand-in. Every
// reproduced function names its source file:line so a reviewer can diff it
// directly against the real file.
//
// CONFIRMED FINDING (this pass): source_gcp.go's accessLatest (line 104-107)
// checks ONLY `resp.GetPayload() == nil`, never `len(resp.GetPayload().GetData()) == 0`
// — the exact emptiness-check gap already found and fixed in awssm.go and
// awskms.go this campaign (docs/findings/2026-09-20-FINDING-awssm-empty-secret-response.md),
// and explicitly checked and found ALREADY CORRECT in gcpsm.go itself by that
// same finding doc ("GCP Secret Manager (gcpsm.go) — already correct, not
// touched"). That prior review checked gcpsm.go but did not examine
// source_gcp.go's separate call site — this is a genuinely new instance of
// the same bug class in a sibling that was not previously audited. See
// TestSourceGCPAccessLatest_EmptyPayloadDataTreatedAsSuccess_PoC and
// FuzzSourceGCPAccessLatestResponse below.
package libsfuzz

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	gax "github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// ---------------------------------------------------------------------------
// Mirrors of keyorix internal/connect/gcpsm.go and
// internal/cli/secret/source_gcp.go. See package doc comment above for why
// these are reproductions, not imports.
// ---------------------------------------------------------------------------

// mirrorGCPSMAccessAPI mirrors gcpsm.go:35-38 gcpSMAccessAPI (AccessSecretVersion
// slice only; Close omitted here — client lifecycle is managed by the test
// harness, not the mirror, since we reuse one mock server across sub-fuzz-runs).
type mirrorGCPSMAccessAPI interface {
	AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
}

// mirrorGCPSMGetSecret mirrors gcpsm.go:126-133 VERBATIM — the tail of
// GCPSecretManagerConnector.GetSecret, starting right after the ref/project
// pinning checks (gcpsm.go:98-119, omitted here as orthogonal to the
// response-parsing question this pass investigates; they run entirely before
// any network call and don't affect what a fuzzed AccessSecretVersion
// response does). This IS the fixed, correct emptiness check — see finding
// doc "GCP Secret Manager (gcpsm.go) — already correct, not touched".
func mirrorGCPSMGetSecret(ctx context.Context, cl mirrorGCPSMAccessAPI, ref string) (string, error) {
	out, err := cl.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{Name: ref})
	if err != nil {
		return "", fmt.Errorf("gcp-secret-manager: access %q: %w", ref, err)
	}
	if out.GetPayload() == nil || len(out.GetPayload().GetData()) == 0 {
		return "", fmt.Errorf("gcp-secret-manager: secret %q has no value", ref)
	}
	return string(out.GetPayload().GetData()), nil
}

// mirrorIsNoAccessibleVersion mirrors source_gcp.go:118-121 isNoAccessibleVersion
// VERBATIM.
func mirrorIsNoAccessibleVersion(err error) bool {
	s, ok := status.FromError(err)
	return ok && (s.Code() == codes.NotFound || s.Code() == codes.FailedPrecondition)
}

// mirrorSourceGCPAccessLatest mirrors source_gcp.go:93-108 gcpClientAdapter.accessLatest
// VERBATIM. THE BUG UNDER STUDY: line 104's `if resp.GetPayload() == nil`
// check has no companion `|| len(resp.GetPayload().GetData()) == 0` — unlike
// gcpsm.go's GetSecret (mirrorGCPSMGetSecret above), which DOES have that
// check.
func mirrorSourceGCPAccessLatest(ctx context.Context, cl mirrorGCPSMAccessAPI, name string) (string, bool, error) {
	resp, err := cl.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
		Name: name + "/versions/latest",
	})
	if err != nil {
		// A secret with no enabled latest version is skipped, not fatal.
		if mirrorIsNoAccessibleVersion(err) {
			return "", false, nil
		}
		return "", false, err
	}
	if resp.GetPayload() == nil {
		return "", false, nil
	}
	return string(resp.GetPayload().GetData()), true, nil // source_gcp.go:107 — no emptiness check, see finding above
}

// ---------------------------------------------------------------------------
// Shared test plumbing: a real in-process gRPC server implementing
// secretmanagerpb.SecretManagerServiceServer, and a real *secretmanager.Client
// dialed against it over a loopback net.Listener. No network calls to real
// GCP, no real credentials — option.WithGRPCConn bypasses ADC/credential
// resolution entirely (confirmed by reading
// google.golang.org/api@v0.297.0/transport/grpc/dial.go:115-116: when
// IsNewAuthLibraryEnabled() and o.GRPCConn != nil, DialPool returns the given
// conn immediately, before any auth/endpoint resolution).
// ---------------------------------------------------------------------------

// mockSMServer implements secretmanagerpb.SecretManagerServiceServer,
// answering AccessSecretVersion with a preset (resp, err) pair and recording
// the last requested Name for inspection.
type mockSMServer struct {
	secretmanagerpb.UnimplementedSecretManagerServiceServer

	mu       sync.Mutex
	resp     *secretmanagerpb.AccessSecretVersionResponse
	err      error
	lastName string
}

func (m *mockSMServer) AccessSecretVersion(_ context.Context, req *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastName = req.GetName()
	if m.err != nil {
		return nil, m.err
	}
	return m.resp, nil
}

func (m *mockSMServer) setResponse(resp *secretmanagerpb.AccessSecretVersionResponse, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resp, m.err = resp, err
}

// startMockSM starts a real grpc.Server on an in-memory bufconn listener (no
// real OS socket — see the fuzz-corpus socket-exhaustion lesson: a real
// loopback net.Listener dialed once per fuzz worker still opens a real TCP
// connection per grpc.NewClient call, and go test -fuzz's default worker
// parallelism was previously shown to exhaust ephemeral ports/TIME_WAIT
// machine-wide), registers mock as the SecretManagerService implementation,
// and returns a real *secretmanager.Client dialed against it plus a cleanup
// func.
func startMockSM(t testing.TB, mock *mockSMServer) (*secretmanager.Client, func()) {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	gs := grpc.NewServer()
	secretmanagerpb.RegisterSecretManagerServiceServer(gs, mock)
	go func() { _ = gs.Serve(lis) }()

	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		gs.Stop()
		_ = lis.Close()
		t.Fatalf("grpc.NewClient: %v", err)
	}

	cl, err := secretmanager.NewClient(context.Background(), option.WithGRPCConn(conn))
	if err != nil {
		gs.Stop()
		_ = lis.Close()
		t.Fatalf("secretmanager.NewClient: %v", err)
	}

	cleanup := func() {
		_ = cl.Close()
		gs.Stop()
		_ = lis.Close()
	}
	return cl, cleanup
}

// guardPanicGCPSM runs fn and turns any panic into a t.Fatalf, so a genuine SDK or
// mirror-code panic is reported as a fuzz crash with full context rather than
// crashing the fuzz worker opaquely.
func guardPanicGCPSM(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PANIC in %s: %v", label, r)
		}
	}()
	fn()
}

const fuzzGCPSMRef = "projects/fuzz-project/secrets/fuzz-secret/versions/latest"

// fuzzErrCode maps a fuzzed int32 to a codes.Code (spanning 0 (OK) .. 16
// (Unauthenticated)), with two deliberate remaps: codes.Unavailable and
// codes.ResourceExhausted are AccessSecretVersion's own two RETRIED codes
// (secret_manager_client.go:112-124 — gax.WithRetry(gax.OnCodes([Unavailable,
// ResourceExhausted], gax.Backoff{Initial: 2s, Max: 60s, Multiplier: 2}))).
// The real SDK client faithfully retries these with real wall-clock backoff
// before giving up — correct production behavior, but fatal to fuzzing
// throughput when a mock deterministically returns one of them on every
// attempt: an earlier run of this exact harness hung for ~60s on a seed using
// codes.Unavailable, diagnosed as exactly this retry policy (not a harness or
// product bug — see this file's git history / pass report). Remapping these
// two to fixed neighbors keeps every OTHER code's fuzzed value meaningful
// (a seed built with int32(codes.NotFound) etc. still produces exactly that
// code) while removing the only two values that turn a fuzz iteration into a
// real-time sleep.
func fuzzErrCode(errCode int32) codes.Code {
	code := codes.Code(uint32(errCode) % 17)
	switch code {
	case codes.OK:
		return codes.Unknown
	case codes.Unavailable:
		return codes.Internal
	case codes.ResourceExhausted:
		return codes.AlreadyExists
	default:
		return code
	}
}

// sanitizeProtoString clamps a fuzzed Go string to valid UTF-8 before it's
// placed in a protobuf string field. Go's native string fuzzer happily
// generates byte sequences that are not valid UTF-8 (e.g. a lone 0x8d byte);
// proto3's wire encoder (google.golang.org/protobuf) correctly REJECTS
// marshaling a string field containing invalid UTF-8 — confirmed by an
// earlier run of this exact harness, which crashed Oracle 3 with "grpc:
// server failed to encode response: ... string field contains invalid
// UTF-8" for a payload that was otherwise completely valid. That is a
// harness-input-space bug, not a gcpsm.go/source_gcp.go bug: the RPC never
// even reaches the client — it fails at the SERVER's own marshal step,
// before any application logic under test runs. A real GCP Secret Manager
// resource name is always a well-formed, valid-UTF-8 path, so this clamp
// only removes fuzz inputs the real wire protocol could never carry in the
// first place — the same kind of input-space correction as this campaign's
// standing clampHTTPStatus precedent (harnesses/libs/awssdk_fuzz_test.go).
func sanitizeProtoString(s string) string {
	return strings.ToValidUTF8(s, "")
}

// buildFuzzedResponse turns fuzzed scalar fields into either a gRPC error or
// an AccessSecretVersionResponse, covering the full structural space: no
// payload, empty-but-non-nil payload, non-empty payload with/without a CRC32C
// field (matching or mismatching the actual data), and an arbitrary echoed
// Name (independent of the requested ref, modeling a confused/malicious
// endpoint).
func buildFuzzedResponse(useErr bool, errCode int32, hasPayload bool, data []byte, hasCrc bool, crc int64, respName string) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	if useErr {
		return nil, status.Error(fuzzErrCode(errCode), "fuzzed error")
	}
	resp := &secretmanagerpb.AccessSecretVersionResponse{Name: sanitizeProtoString(respName)}
	if hasPayload {
		payload := &secretmanagerpb.SecretPayload{Data: data}
		if hasCrc {
			payload.DataCrc32C = &crc
		}
		resp.Payload = payload
	}
	return resp, nil
}

// ---------------------------------------------------------------------------
// FuzzGCPSMAccessSecretVersionResponse — drives the REAL gcpsm.go mirror
// (mirrorGCPSMGetSecret) through a real gRPC round trip against arbitrary
// fuzzed AccessSecretVersion responses. This is the live, timed fuzz target
// for this pass: gcpsm.go's own emptiness check is already correct, so this
// is a regression guard (verified red/green further down via
// TestMirrorGCPSMGetSecret_RegressionGuard), expected to run clean.
//
// CONNECTION REUSE (important for local fuzzing hygiene): the mock gRPC
// server + real *secretmanager.Client are created ONCE per fuzzing worker
// process, OUTSIDE f.Fuzz's callback, and reused for every iteration in that
// process (only mock.setResponse changes per-iteration, guarded by its own
// mutex). Dialing a fresh net.Listener/grpc.Server/grpc.ClientConn on every
// single fuzz execution would open a new loopback TCP connection per
// iteration — at native-fuzzer throughput (thousands/sec) that piles up
// ephemeral sockets in TIME_WAIT fast enough to exhaust the local port range
// for the whole machine. One shared, long-lived connection per worker
// process (bounded by -parallel) avoids that entirely, and is also more
// representative of a real client, which does not reconnect per RPC.
// ---------------------------------------------------------------------------
func FuzzGCPSMAccessSecretVersionResponse(f *testing.F) {
	f.Add(false, int32(0), true, []byte("s3cr3t-value"), true, int64(12345), fuzzGCPSMRef)
	f.Add(false, int32(0), true, []byte("s3cr3t-value"), false, int64(0), fuzzGCPSMRef)
	f.Add(false, int32(0), false, []byte(nil), false, int64(0), "")
	f.Add(false, int32(0), true, []byte{}, false, int64(0), fuzzGCPSMRef)
	f.Add(false, int32(0), true, []byte{}, true, int64(0), fuzzGCPSMRef)
	f.Add(true, int32(codes.NotFound), false, []byte(nil), false, int64(0), "")
	f.Add(true, int32(codes.PermissionDenied), false, []byte(nil), false, int64(0), "")
	f.Add(true, int32(codes.Internal), false, []byte(nil), false, int64(0), "")
	f.Add(false, int32(0), true, []byte("s3cr3t"), true, int64(-999999999), "projects/OTHER-project/secrets/x/versions/1")

	mock := &mockSMServer{}
	cl, cleanup := startMockSM(f, mock)
	f.Cleanup(cleanup)

	f.Fuzz(func(t *testing.T, useErr bool, errCode int32, hasPayload bool, data []byte, hasCrc bool, crc int64, respName string) {
		resp, rpcErr := buildFuzzedResponse(useErr, errCode, hasPayload, data, hasCrc, crc, respName)
		mock.setResponse(resp, rpcErr)

		var val string
		var err error
		guardPanicGCPSM(t, "mirrorGCPSMGetSecret", func() {
			val, err = mirrorGCPSMGetSecret(context.Background(), cl, fuzzGCPSMRef)
		})

		// Oracle 1: fail-closed on any RPC error.
		if useErr && err == nil {
			t.Fatalf("BYPASS: RPC error (code %v) treated as success, val=%q", fuzzErrCode(errCode), val)
		}

		// Oracle 2 (THE INVARIANT THIS PASS VERIFIES HOLDS): a response with no
		// payload, or a non-nil payload with empty Data, must never be treated
		// as a successful fetch. gcpsm.go:130 already guards this
		// (`out.GetPayload() == nil || len(out.GetPayload().GetData()) == 0`) —
		// this oracle exists to confirm that guard holds under fuzzing, not
		// just by static reading (per this campaign's standing "verify a
		// repaired [i.e. already-correct] check by breaking its subject"
		// discipline — see TestMirrorGCPSMGetSecret_RegressionGuard below for
		// the red/green proof that this oracle is actually load-bearing).
		if !useErr && (!hasPayload || len(data) == 0) && err == nil {
			t.Fatalf("BYPASS: empty/missing secret data (hasPayload=%v, len(data)=%d) treated as a successful fetch, val=%q", hasPayload, len(data), val)
		}

		// Oracle 3: a genuinely non-empty payload must round-trip byte-for-byte.
		if !useErr && hasPayload && len(data) > 0 {
			if err != nil {
				t.Fatalf("FALSE NEGATIVE: non-empty payload (len=%d) rejected: %v", len(data), err)
			}
			if val != string(data) {
				t.Fatalf("DATA CORRUPTION: got %q, want %q", val, string(data))
			}
		}

		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorGCPSMGetSecret (expected O(10))", n)
		}
	})
}

// TestMirrorGCPSMGetSecret_RegressionGuard is the red/green proof that
// FuzzGCPSMAccessSecretVersionResponse's Oracle 2 is load-bearing, not
// vacuous: it directly exercises the two boundary shapes (nil payload; non-nil
// payload with empty Data) that the guard exists to catch, so a future
// accidental weakening of gcpsm.go's check (e.g. reverting to
// `out.GetPayload() == nil` alone, mirroring the source_gcp.go bug found by
// this same pass) would be caught here even before a fuzz run.
func TestMirrorGCPSMGetSecret_RegressionGuard(t *testing.T) {
	cases := []struct {
		name string
		resp *secretmanagerpb.AccessSecretVersionResponse
	}{
		{"nil payload", &secretmanagerpb.AccessSecretVersionResponse{Name: fuzzGCPSMRef}},
		{"empty-but-non-nil payload", &secretmanagerpb.AccessSecretVersionResponse{Name: fuzzGCPSMRef, Payload: &secretmanagerpb.SecretPayload{Data: []byte{}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mock := &mockSMServer{}
			mock.setResponse(c.resp, nil)
			cl, cleanup := startMockSM(t, mock)
			defer cleanup()

			val, err := mirrorGCPSMGetSecret(context.Background(), cl, fuzzGCPSMRef)
			if err == nil {
				t.Fatalf("expected an error for %s, got success with val=%q", c.name, val)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// FuzzSourceGCPAccessLatestResponse — the same invariant applied to
// mirrorSourceGCPAccessLatest (source_gcp.go's accessLatest). UNLIKE
// FuzzGCPSMAccessSecretVersionResponse above, this target is EXPECTED to
// crash almost immediately once real fuzzing mutates toward
// hasPayload=true/data=empty, because source_gcp.go's real code has the gap
// (line 104-107, no length check) — see package doc comment "CONFIRMED
// FINDING" and TestSourceGCPAccessLatest_EmptyPayloadDataTreatedAsSuccess_PoC
// for the deterministic, non-fuzzed proof. This target is still defined (and
// was actually run live — see this pass's report for the exact crash) rather
// than only asserted via the PoC, because a live-fuzz-discovered failure is
// stronger evidence than a hand-written one: it demonstrates the gap is
// reachable through the REAL wire-level response path, not just through
// direct mirror-function invocation.
// ---------------------------------------------------------------------------
func FuzzSourceGCPAccessLatestResponse(f *testing.F) {
	// Deliberately no known-failing seed here (mirrors this campaign's
	// standing convention for a target with a known live crash — see
	// FuzzKMSEncryptResponse in awssdk_fuzz_test.go's own doc comment): a
	// hardcoded failing seed would make `go test ./...` (which replays every
	// f.Add seed as an ordinary subtest, not just `-fuzz` runs) permanently
	// red. The only seed is a normal, non-empty secret; -fuzz mutation finds
	// the gap on its own within its first handful of executions.
	f.Add(false, int32(0), true, []byte("s3cr3t-value"), fuzzGCPSMRef)
	f.Add(true, int32(codes.NotFound), false, []byte(nil), "")
	f.Add(true, int32(codes.FailedPrecondition), false, []byte(nil), "")
	f.Add(true, int32(codes.PermissionDenied), false, []byte(nil), "")

	// See FuzzGCPSMAccessSecretVersionResponse's "CONNECTION REUSE" comment
	// above — one shared mock server + client per worker process, not one per
	// iteration, to avoid ephemeral-port exhaustion under native-fuzzer
	// throughput.
	mock := &mockSMServer{}
	cl, cleanup := startMockSM(f, mock)
	f.Cleanup(cleanup)

	f.Fuzz(func(t *testing.T, useErr bool, errCode int32, hasPayload bool, data []byte, respName string) {
		resp, rpcErr := buildFuzzedResponse(useErr, errCode, hasPayload, data, false, 0, respName)
		mock.setResponse(resp, rpcErr)

		var val string
		var ok bool
		var err error
		guardPanicGCPSM(t, "mirrorSourceGCPAccessLatest", func() {
			val, ok, err = mirrorSourceGCPAccessLatest(context.Background(), cl, "projects/fuzz-project/secrets/fuzz-secret")
		})

		// isNoAccessibleVersion-classified errors are an intentional skip
		// (ok=false, err=nil) — not a bypass.
		isSkip := useErr && mirrorIsNoAccessibleVersion(status.Error(fuzzErrCode(errCode), "fuzzed error"))
		if useErr && !isSkip && err == nil {
			t.Fatalf("BYPASS: non-skip RPC error treated as success, ok=%v val=%q", ok, val)
		}

		// THE INVARIANT (currently FALSE for source_gcp.go — see doc comment):
		// empty/missing secret data must not be reported as ok=true.
		if !useErr && (!hasPayload || len(data) == 0) && ok {
			t.Fatalf("BYPASS: empty/missing secret data (hasPayload=%v, len(data)=%d) treated as a successful fetch (ok=true, val=%q) — source_gcp.go:104-107 has no length check, only a nil check", hasPayload, len(data), val)
		}

		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorSourceGCPAccessLatest (expected O(10))", n)
		}
	})
}

// TestSourceGCPAccessLatest_EmptyPayloadDataTreatedAsSuccess_PoC —
// single-shot, deterministic demonstration of the FuzzSourceGCPAccessLatestResponse
// finding, isolated from the fuzzer's random search so it can be read and
// re-run independently. Concrete downstream impact: collectGCP
// (source_gcp.go:47-71) treats ok=true as "import this secret" — an
// empty-valued upstream secret gets silently imported into keyorix as a
// secret with value "" (via explodeValue, source.go:96-121, whose fallback
// path for a non-JSON string is `{Name: baseName, Value: raw}` with raw=""),
// rather than being skipped with the "~ Skipped ... (no accessible version)"
// message collectGCP already prints for the sibling case (all versions
// disabled/destroyed, which surfaces as a NotFound/FailedPrecondition error
// instead of a 2xx-with-empty-payload response).
func TestSourceGCPAccessLatest_EmptyPayloadDataTreatedAsSuccess_PoC(t *testing.T) {
	resp := &secretmanagerpb.AccessSecretVersionResponse{
		Name:    "projects/fuzz-project/secrets/fuzz-secret/versions/latest",
		Payload: &secretmanagerpb.SecretPayload{Data: []byte{}}, // non-nil Payload, zero-length Data
	}
	mock := &mockSMServer{}
	mock.setResponse(resp, nil)
	cl, cleanup := startMockSM(t, mock)
	defer cleanup()

	val, ok, err := mirrorSourceGCPAccessLatest(context.Background(), cl, "projects/fuzz-project/secrets/fuzz-secret")
	if err != nil {
		t.Fatalf("expected mirrorSourceGCPAccessLatest to return success=nil-error (demonstrating the gap), got error: %v", err)
	}
	if !ok {
		t.Fatalf("test setup bug: expected ok=true (demonstrating the gap), got ok=false")
	}
	if val != "" {
		t.Fatalf("test setup bug: expected an empty value, got %q", val)
	}
	t.Logf("CONFIRMED: accessLatest returned (val=%q, ok=%v, err=%v) for a response with a non-nil Payload and zero-length Data — source_gcp.go's real accessLatest (line 104-107) checks only `resp.GetPayload() == nil`, never the Data length, so this would be silently imported into keyorix as an empty-valued secret instead of being skipped.", val, ok, err)
}

// ---------------------------------------------------------------------------
// TestGCPSM_CRC32CMismatchNotVerified_PoC — deterministic demonstration that
// neither gcpsm.go, source_gcp.go, nor the SDK itself verifies DataCrc32C
// against the actual Data. Scoped LOW/informational: see package doc comment
// "CRC32C verification". Not a live fuzz oracle (asserting CRC rejection
// would fail unconditionally, since nothing in the code under test claims to
// check it — the task's own instruction is to assert this only "if Keyorix's
// code claims to check it").
// ---------------------------------------------------------------------------
func TestGCPSM_CRC32CMismatchNotVerified_PoC(t *testing.T) {
	realData := []byte("the-real-secret-value")
	wrongCrc := int64(1) // deliberately does not match realData's actual CRC32C
	resp := &secretmanagerpb.AccessSecretVersionResponse{
		Name:    fuzzGCPSMRef,
		Payload: &secretmanagerpb.SecretPayload{Data: realData, DataCrc32C: &wrongCrc},
	}
	mock := &mockSMServer{}
	mock.setResponse(resp, nil)
	cl, cleanup := startMockSM(t, mock)
	defer cleanup()

	val, err := mirrorGCPSMGetSecret(context.Background(), cl, fuzzGCPSMRef)
	if err != nil {
		t.Fatalf("expected mirrorGCPSMGetSecret to succeed (demonstrating CRC32C is not checked), got error: %v", err)
	}
	if val != string(realData) {
		t.Fatalf("test setup bug: expected %q, got %q", realData, val)
	}
	t.Logf("CONFIRMED: GetSecret accepted Data=%q with a deliberately-wrong DataCrc32C=%d with no error — gcpsm.go never reads DataCrc32C, and the SDK client (secret_manager_client.go) never computes or compares it either.", realData, wrongCrc)
}

// ---------------------------------------------------------------------------
// TestGCPSM_ResponseNameMismatchNotVerified_PoC — deterministic demonstration
// that neither call site checks the response's echoed Name against the Name
// that was actually requested (a confused-deputy-style check, analogous to
// the AWS KMS pass's TestKMSDecrypt_KeyIdMismatchNotVerified_PoC). Scoped
// LOW/informational for the identical reason: over a real, truthful GCP
// endpoint this can never happen (AccessSecretVersion only ever returns the
// version it was asked for), so it matters only if the endpoint itself is
// already malicious/compromised — and this pass's own endpoint-override
// analysis above found no keyorix-reachable way to redirect the endpoint in
// the first place.
// ---------------------------------------------------------------------------
func TestGCPSM_ResponseNameMismatchNotVerified_PoC(t *testing.T) {
	requestedRef := fuzzGCPSMRef
	respondingName := "projects/DIFFERENT-project-attacker-controlled/secrets/other/versions/1"
	resp := &secretmanagerpb.AccessSecretVersionResponse{
		Name:    respondingName,
		Payload: &secretmanagerpb.SecretPayload{Data: []byte("attacker-supplied-value")},
	}
	mock := &mockSMServer{}
	mock.setResponse(resp, nil)
	cl, cleanup := startMockSM(t, mock)
	defer cleanup()

	val, err := mirrorGCPSMGetSecret(context.Background(), cl, requestedRef)
	if err != nil {
		t.Fatalf("expected mirrorGCPSMGetSecret to succeed (demonstrating the gap), got error: %v", err)
	}
	if val != "attacker-supplied-value" {
		t.Fatalf("test setup bug: unexpected value %q", val)
	}
	t.Logf("CONFIRMED: GetSecret(%q) succeeded with val=%q from a response echoing Name=%q, which differs from the requested ref — gcpsm.go's real GetSecret never reads out.GetName() to cross-check it.", requestedRef, val, respondingName)
}
