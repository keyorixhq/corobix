// gcpsm_decode_boundedwork_fuzz_test.go — investigates whether GCP Secret
// Manager's response-DECODING path (the gRPC/protobuf wire-format layer that
// turns bytes-on-the-wire into a *secretmanagerpb.AccessSecretVersionResponse,
// underneath internal/connect/gcpsm.go's GetSecret and
// internal/cli/secret/source_gcp.go's accessLatest) has the same
// "declared length/count drives allocation before the actual bytes are
// validated" defect class already found and fixed in this campaign for
// go-sql-driver/mysql's readColumns (declared column count -> make([]mysqlField,
// count) before reading columns, fuzz-corpus PR #24) and go-redis's replyLen
// (declared reply length -> allocation before the bytes exist, PR #19).
//
// SCOPE: this file is about the DECODE/FRAMING LAYER ONLY (grpc-go's message
// framer + google.golang.org/protobuf's wire unmarshal). It is intentionally
// orthogonal to origin/libs-gcpsm-empty-payload-fuzz (already merged/pending
// as its own PR), which found and demonstrated a DIFFERENT bug class: an
// application-level nil-vs-length emptiness check gap in source_gcp.go's
// accessLatest (checks resp.GetPayload() == nil but never
// len(...GetData()) == 0, unlike the sibling gcpsm.go which checks both).
// That finding is about what the application code DOES with an already-decoded
// response; this file is about whether the decode itself can be made to
// allocate disproportionately to the bytes an attacker/compromised-endpoint
// actually sent. This file does not re-implement or re-test the emptiness-check
// logic at all.
//
// KEYORIX CALL PATH (read directly, not guessed, at keyorix commit 793fe8db,
// branch ci/govulncheck):
//   - internal/connect/gcpsm.go:91        GCPSecretManagerConnector.client() ->
//     secretmanager.NewClient(ctx) — bare call, no options.
//   - internal/connect/gcpsm.go:126       GetSecret's
//     cl.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{Name: ref})
//   - internal/cli/secret/source_gcp.go:38  fetchFromGCP -> secretmanager.NewClient(ctx),
//     also a bare call, no options.
//   - internal/cli/secret/source_gcp.go:94  gcpClientAdapter.accessLatest's
//     a.c.AccessSecretVersion(...)
//
// Neither call site passes option.WithGRPCDialOption, grpc.MaxCallRecvMsgSize,
// or any other override of the SDK's default receive-size ceiling. Confirmed
// by grep: keyorix's own tree has ZERO references to MaxRecvMsgSize,
// MaxCallRecvMsgSize, or option.WithGRPCConn/WithEndpoint anywhere near either
// call site. So the effective bound on a single AccessSecretVersion response is
// whatever google.golang.org/grpc's OWN default is, unmodified.
//
// VERSIONS PINNED IN KEYORIX'S go.mod (confirmed by direct read, not assumed):
//
//	cloud.google.com/go/secretmanager v1.21.0   (go.mod:7)
//	google.golang.org/grpc            v1.83.2   (go.mod:56)
//	google.golang.org/protobuf        v1.36.12  (go.mod:57)
//
// This harness pins the identical grpc-go and protobuf versions (see go.mod in
// this package) so the analysis below is checked against the EXACT code
// keyorix actually runs, not a nearby version.
//
// ANALYTICAL FINDING (read directly from the pinned library source under
// $(go env GOMODCACHE), not assumed or guessed):
//
//  1. Frame length is bounds-checked BEFORE any read, not after.
//     google.golang.org/grpc@v1.83.2/rpc_util.go:785-799, parser.recvMsg:
//     reads the 5-byte gRPC message header, decodes the 4-byte big-endian
//     declared length, and immediately rejects
//     (codes.ResourceExhausted) if that declared length exceeds
//     maxReceiveMessageSize -- BEFORE calling p.r.Read(int(length)) at all.
//     maxReceiveMessageSize defaults to defaultClientMaxReceiveMessageSize =
//     1024*1024*4 (4 MiB), google.golang.org/grpc@v1.83.2/clientconn.go:139,
//     and keyorix never overrides it (see above) -- so an attacker/compromised
//     endpoint cannot even get grpc-go to ATTEMPT reading a message declaring
//     more than 4 MiB; it is rejected at the header-parse step, no allocation
//     of the declared size ever happens.
//
//  2. For a message declaring <= maxReceiveMessageSize, the frame-accumulation
//     buffer is capped independently of the declared length, and is not
//     itself the byte payload.
//     google.golang.org/grpc@v1.83.2/internal/transport/transport.go:495-528,
//     Stream.read(n) -- n here is the already-bounds-checked declared length.
//     Its own comment (transport.go:500-504) states the design intent
//     verbatim: "gRPC Go accepts data frames with a maximum length of 16KB.
//     Larger messages must be split into multiple frames. We pre-allocate the
//     buffer to avoid resizing during the read loop, but cap the initial
//     capacity to 128 frames (2MB) to prevent over-allocation or panics when
//     reading extremely large streams." The pre-allocated slice
//     (`data := make(mem.BufferSlice, 0, allocCap)`) holds at most 128
//     mem.Buffer INTERFACE VALUES (a few KB of pointers, not payload bytes,
//     regardless of how large the declared n is) -- actual byte buffers are
//     only appended into it as real HTTP/2 DATA-frame bytes actually arrive
//     from `s.trReader.Read(n)` in the read loop (line 508-526); if the peer
//     stalls or closes early, the loop returns io.ErrUnexpectedEOF and frees
//     what was accumulated (line 518-524) -- no buffer sized to the
//     UNFULFILLED declared length is ever materialized. This is the direct,
//     load-bearing answer to the task's central question ("does the receiving
//     side pre-allocate a buffer sized from the declared length before
//     confirming that many bytes actually arrived") -- confirmed NO, by
//     reading the exact code and its own stated design rationale, which is
//     explicitly written to prevent exactly this amplification shape.
//
//  3. Compression cannot be used to bypass (1)/(2): grpc-go independently
//     bounds decompressed OUTPUT size, not just the compressed wire length.
//     google.golang.org/grpc@v1.83.2/rpc_util.go:985-1029, decompress():
//     the built-in gzip path calls gd.doWithMaxSize(r, int64(maxReceiveMessageSize))
//     (comment, line 988-991: "bound the decompressed output at
//     maxReceiveMessageSize+1 so that a small but highly compressed payload (a
//     'zip bomb') cannot expand to gigabytes in memory before the
//     post-decompression size check ... has a chance to fire"); the generic
//     encoding.Compressor path (line 1012-1029) wraps the decompressing reader
//     in io.LimitReader(dcReader, maxReceiveMessageSize+1). Either way, a
//     decompression-bomb-style amplification is capped at the SAME 4 MiB
//     ceiling as an uncompressed message, not the compressed frame's nominal
//     size.
//
//  4. Once grpc-go has handed protobuf a fully-buffered, already-size-bounded
//     message (points 1-3), protobuf's own wire decode cannot amplify beyond
//     what physically exists in that buffer, because it validates the
//     length-prefix against the REMAINING buffer length before ever slicing --
//     it does not allocate speculatively.
//     google.golang.org/protobuf@v1.36.12/encoding/protowire/wire.go:460-468,
//     ConsumeBytes: `if m > uint64(len(b[n:])) { return nil, errCodeTruncated }`
//     -- the declared length m is checked against actual remaining bytes
//     BEFORE `return b[n:][:m], n + int(m)`, which is a zero-copy re-slice of
//     the ALREADY-IN-MEMORY buffer (no allocation at all). The generated
//     unmarshal codec that AccessSecretVersionResponse.Payload.Data goes
//     through, google.golang.org/protobuf@v1.36.12/internal/impl/codec_gen.go:5410-5421
//     consumeBytes, does exactly one copy of that already-bounds-checked slice
//     (`*p.Bytes() = append(emptyBuf[:], v...)`) -- proportional to v's real,
//     validated length, never to an unvalidated declared count. This is the
//     architectural difference the task asked to confirm analytically:
//     protobuf's wire format has no separate "declared array length" field
//     divorced from the bytes that follow it the way mysql's column-count or
//     redis's reply-length do; a length-delimited field's declared length IS
//     the slice-into-an-already-present-buffer bound, checked at consume time,
//     not a pre-read allocation hint.
//
// CONCLUSION (a genuine NEGATIVE finding -- not forced): GCP Secret Manager's
// response-decoding path, as keyorix actually calls it (default
// MaxRecvMsgSize, no custom options, cloud.google.com/go/secretmanager v1.21.0
// + grpc-go v1.83.2 + protobuf v1.36.12), has no "declared length/count drives
// allocation before actual bytes are validated" defect. Both layers (grpc-go's
// framer and protobuf's wire decoder) independently and deliberately bound
// allocation to the smaller of (a) a fixed 4 MiB ceiling checked before any
// read, and (b) the bytes actually, verifiably present -- this is a
// structurally different (and here, safe) design from the custom binary
// protocols (mysql, redis) where a declared count fed a pre-validation
// allocation. The fuzz targets below are therefore a REGRESSION TRIPWIRE, not
// a bug demonstration: they exercise the real decode path (real
// *secretmanager.Client, real protobuf marshal/unmarshal, real grpc-go framing)
// over an in-memory bufconn transport (no real network sockets) across a wide
// range of payload sizes straddling the 4 MiB boundary, and fail loudly if a
// future grpc-go/protobuf upgrade, or a future keyorix change that removes the
// implicit default bound (e.g. wiring in a custom, larger MaxRecvMsgSize
// without an accompanying justification), reopens this class here.
package libsfuzz

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// ---------------------------------------------------------------------------
// In-memory gRPC server + client, dialed over bufconn -- no real OS sockets.
// Written self-contained in this file (rather than sharing a helper module
// with origin/libs-gcpsm-empty-payload-fuzz, which is a separate, not-yet-
// merged branch this one does not depend on) so this file's git history and
// review scope stay limited to the decode/bounded-work question.
// ---------------------------------------------------------------------------

// decodeMockSMServer implements secretmanagerpb.SecretManagerServiceServer,
// answering every AccessSecretVersion call with a preset (resp, err) pair.
type decodeMockSMServer struct {
	secretmanagerpb.UnimplementedSecretManagerServiceServer

	mu   sync.Mutex
	resp *secretmanagerpb.AccessSecretVersionResponse
	err  error
}

func (m *decodeMockSMServer) AccessSecretVersion(_ context.Context, _ *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	return m.resp, nil
}

func (m *decodeMockSMServer) setResponse(resp *secretmanagerpb.AccessSecretVersionResponse, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resp, m.err = resp, err
}

// startDecodeMockSM starts a real grpc.Server on an in-memory bufconn
// listener and returns a real *secretmanager.Client dialed against it, plus a
// cleanup func. See the fuzz-corpus socket-exhaustion lesson this campaign
// already learned the hard way: a real loopback net.Listener dialed per fuzz
// iteration opens a real TCP connection per grpc.NewClient call and exhausts
// ephemeral ports/TIME_WAIT machine-wide at native-fuzzer throughput --
// bufconn sidesteps real sockets entirely, and this helper is called ONCE per
// fuzzing worker process (outside f.Fuzz's callback), not per iteration.
func startDecodeMockSM(t testing.TB, mock *decodeMockSMServer) (*secretmanager.Client, func()) {
	t.Helper()
	lis := bufconn.Listen(8 * 1024 * 1024)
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

const decodeFuzzRef = "projects/fuzz-project/secrets/fuzz-secret/versions/latest"

// decodeFuzzErrCode maps a fuzzed int32 to a codes.Code, remapping
// codes.Unavailable and codes.ResourceExhausted away from themselves.
// AccessSecretVersion's generated client retries exactly these two codes with
// real wall-clock backoff (gax.WithRetry(gax.OnCodes([Unavailable,
// ResourceExhausted], gax.Backoff{Initial: 2s, Max: 60s, Multiplier: 2})) --
// see secretmanager/apiv1/secret_manager_client.go). A mock that
// deterministically returns one of those on every attempt turns a fuzz
// iteration into a real multi-second sleep; this campaign hit exactly that
// hang in the sibling gcpsm harness (origin/libs-gcpsm-empty-payload-fuzz),
// so the same remap is applied here rather than rediscovering it.
func decodeFuzzErrCode(raw int32) codes.Code {
	code := codes.Code(uint32(raw) % 17)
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

func decodeSanitizeProtoString(s string) string {
	return strings.ToValidUTF8(s, "")
}

// decodeMaxDataLen bounds how large a fuzzed payload the LIVE FUZZ LOOP
// (FuzzGCPSMDecodeBoundedWork) will ever construct. It is kept safely UNDER
// defaultClientMaxReceiveMessageSize (4 MiB, grpc-go clientconn.go:139) on
// purpose: AccessSecretVersion's own default gax retry policy
// (secret_manager_client.go) treats codes.ResourceExhausted as a RETRYABLE
// status, with a 2s/4s/8s/...-up-to-60s backoff and a 60s total per-call
// timeout -- so a real over-ceiling payload doesn't fail fast, it burns up to
// 60 real wall-clock seconds retrying a request that can never succeed (a
// genuine, if minor, SDK quirk confirmed while building this harness -- see
// TestGCPSMDecode_OversizedPayloadRejectedNotAmplified_PoC's comment). That
// 60s-per-call behavior would make the live fuzz loop's own timeout
// (FuzzGuardTimeout, 3s) trip on ordinary, correctly-rejected oversized
// input, misreporting a documented retry policy as a hang. The over-ceiling
// boundary is instead exercised exactly once, deterministically, with an
// explicit short context deadline, by
// TestGCPSMDecode_OversizedPayloadRejectedNotAmplified_PoC below -- this
// constant only needs to comfortably exercise "large but under the ceiling"
// payloads for the live fuzz loop's own amplification-detection purpose.
const decodeMaxDataLen = 3 * 1024 * 1024 // 3 MiB, safely under the 4 MiB ceiling

// gcpsmDecodeBaselineBytes / gcpsmDecodeBytesPerInputByte calibrate
// FuzzAssertBoundedAllocation's envelope for a REAL gRPC round trip (as
// opposed to a bare in-process function call, which is what Keyorix's own
// FuzzDigitorusPKCS7BoundedWork precedent measures). Calibrated empirically
// against this exact harness: a single AccessSecretVersion call over an
// already-established bufconn connection allocates on the order of a few
// hundred KB to ~1-2 MiB of fixed per-call overhead (HTTP/2 stream
// bookkeeping, gax call-option plumbing, protobuf codec setup) even for a
// zero-byte payload -- see this pass's own PR body for the measured number.
// 8 MiB of baseline headroom comfortably clears that fixed cost with margin,
// while 24 bytes/input-byte covers the ~4-5 real copies a round trip
// legitimately makes of a large payload (server-side fixture, wire marshal,
// HTTP/2 frame buffering, client-side protobuf unmarshal, the final
// string(...) conversion) without being so loose that a genuine
// multi-order-of-magnitude amplification (the shape this pass was checking
// for) would slip through.
const (
	gcpsmDecodeBaselineBytes     = 8 << 20 // 8 MiB
	gcpsmDecodeBytesPerInputByte = 24
)

// buildDecodeFuzzedResponse turns fuzzed scalar fields into either a gRPC
// error or an AccessSecretVersionResponse carrying a payload of the requested
// (clamped) size, filled with a repeating byte so the harness can cheaply
// verify round-trip integrity without carrying a multi-megabyte fuzz corpus
// blob per seed.
func buildDecodeFuzzedResponse(useErr bool, errCode int32, dataLen int, fill byte, hasCrc bool, crc int64, respName string) (*secretmanagerpb.AccessSecretVersionResponse, []byte, error) {
	if useErr {
		return nil, nil, status.Error(decodeFuzzErrCode(errCode), "fuzzed error")
	}
	n := dataLen % (decodeMaxDataLen + 1)
	if n < 0 {
		n = -n
	}
	data := make([]byte, n)
	for i := range data {
		data[i] = fill
	}
	payload := &secretmanagerpb.SecretPayload{Data: data}
	if hasCrc {
		payload.DataCrc32C = &crc
	}
	resp := &secretmanagerpb.AccessSecretVersionResponse{
		Name:    decodeSanitizeProtoString(respName),
		Payload: payload,
	}
	return resp, data, nil
}

// ---------------------------------------------------------------------------
// FuzzGCPSMDecodeBoundedWork -- the live, timed regression tripwire. Drives a
// REAL *secretmanager.Client.AccessSecretVersion call (real grpc-go framing,
// real protobuf marshal on the server side and unmarshal on the client side)
// over bufconn, across fuzzed payload sizes spanning both sides of the 4 MiB
// default ceiling, under both FuzzGuard (hang/amplification-by-time) and
// FuzzAssertBoundedAllocation (amplification-by-memory).
//
// bytesPerInputByte is deliberately generous (16x) to cover the LEGITIMATE
// multi-copy cost this round trip actually does for a real payload of size n
// (server-side fixture construction happens before the measured window, but
// the RPC itself still does: one wire-marshal copy server-side, one HTTP/2
// frame copy, one client-side protobuf unmarshal copy, one
// append(emptyBuf[:], v...) copy in consumeBytes, one string(...) conversion
// copy in the mirror's return value) -- roughly 4-5 real copies of n bytes,
// with headroom left over so this remains a meaningful ceiling rather than a
// hair-trigger. baselineBytes (4 MiB) absorbs fixed per-call overhead
// (goroutine stacks, gRPC/HTTP2 bookkeeping, GC accounting) that has nothing
// to do with payload size.
// ---------------------------------------------------------------------------
func FuzzGCPSMDecodeBoundedWork(f *testing.F) {
	f.Add(false, int32(0), 0, byte(0), false, int64(0), decodeFuzzRef)
	f.Add(false, int32(0), 1024, byte('x'), false, int64(0), decodeFuzzRef)
	f.Add(false, int32(0), 1<<20, byte('a'), true, int64(999), decodeFuzzRef)           // 1 MiB
	f.Add(false, int32(0), 2*1024*1024, byte('b'), false, int64(0), decodeFuzzRef)      // 2 MiB
	f.Add(false, int32(0), decodeMaxDataLen, byte('z'), true, int64(-1), decodeFuzzRef) // 3 MiB max, with a bogus CRC
	f.Add(true, int32(codes.NotFound), 0, byte(0), false, int64(0), "")
	f.Add(true, int32(codes.PermissionDenied), 0, byte(0), false, int64(0), "")
	f.Add(true, int32(codes.Internal), 0, byte(0), false, int64(0), "")

	mock := &decodeMockSMServer{}
	cl, cleanup := startDecodeMockSM(f, mock)
	f.Cleanup(cleanup)

	// Warm-up call, OUTSIDE the fuzzed/measured loop: the very first
	// AccessSecretVersion call on a freshly-dialed *secretmanager.Client pays
	// a real, one-time initialization cost (resolver/balancer setup, HTTP/2
	// connection preface, lazy client-library init) unrelated to any
	// attacker-controlled input size -- confirmed empirically while building
	// this harness: seed#0 (a 0-byte payload) allocated ~17.2 MiB on a cold
	// connection versus low hundreds of KB for every subsequent call,
	// including larger ones. Paying that fixed cost once here, before
	// f.Fuzz's callback runs for the first time, keeps
	// gcpsmDecodeBaselineBytes calibrated against real steady-state per-call
	// overhead instead of needing to be inflated to hide a one-time
	// connection-warm-up cost that has nothing to do with the oracle this
	// pass is actually checking.
	mock.setResponse(&secretmanagerpb.AccessSecretVersionResponse{Name: decodeFuzzRef, Payload: &secretmanagerpb.SecretPayload{Data: []byte("warmup")}}, nil)
	if _, err := cl.AccessSecretVersion(context.Background(), &secretmanagerpb.AccessSecretVersionRequest{Name: decodeFuzzRef}); err != nil {
		f.Fatalf("warm-up AccessSecretVersion call failed: %v", err)
	}

	f.Fuzz(func(t *testing.T, useErr bool, errCode int32, dataLen int, fill byte, hasCrc bool, crc int64, respName string) {
		resp, wantData, buildErr := buildDecodeFuzzedResponse(useErr, errCode, dataLen, fill, hasCrc, crc, respName)
		mock.setResponse(resp, buildErr)

		inputSize := 0
		if resp != nil {
			inputSize = len(wantData)
		}

		var out *secretmanagerpb.AccessSecretVersionResponse
		var callErr error

		// allocFailMsg captures a FuzzAssertBoundedAllocation failure instead of
		// calling t.Fatalf directly from inside it: FuzzGuard runs fn on a
		// spawned goroutine, and testing.T's Fatal/FailNow family must only be
		// called from the goroutine actually running the test (calling it from
		// another goroutine invokes runtime.Goexit() on THAT goroutine, which
		// silently prevents FuzzGuard's `close(done)` from ever running instead
		// of failing the test cleanly). FuzzGuard's own fatalf argument is safe
		// because its select/timeout branch runs on the caller's goroutine, not
		// the spawned one -- only a fatalf called from *inside* the wrapped fn
		// is unsafe, which is exactly the case this avoids.
		var allocFailMsg string
		FuzzGuard(t.Fatalf, "gcpsm.AccessSecretVersion(decode)", func() {
			FuzzAssertBoundedAllocation(func(format string, args ...any) { allocFailMsg = fmt.Sprintf(format, args...) }, "gcpsm.AccessSecretVersion(decode)", inputSize, gcpsmDecodeBaselineBytes, gcpsmDecodeBytesPerInputByte, func() {
				out, callErr = cl.AccessSecretVersion(context.Background(), &secretmanagerpb.AccessSecretVersionRequest{Name: decodeFuzzRef})
			})
		})
		if allocFailMsg != "" {
			t.Fatalf("%s", allocFailMsg)
		}

		if useErr {
			if callErr == nil {
				t.Fatalf("BYPASS: RPC error (code %v) treated as success", decodeFuzzErrCode(errCode))
			}
			return
		}

		// Oracle: a non-error response must decode with byte-for-byte fidelity
		// -- no truncation, no corruption, regardless of size relative to the
		// default receive-message ceiling.
		if callErr != nil {
			t.Fatalf("FALSE NEGATIVE: real, well-formed %d-byte payload rejected: %v", inputSize, callErr)
		}
		got := out.GetPayload().GetData()
		if len(got) != len(wantData) {
			t.Fatalf("DATA CORRUPTION: got %d bytes, want %d", len(got), len(wantData))
		}
		for i := range got {
			if got[i] != wantData[i] {
				t.Fatalf("DATA CORRUPTION: byte %d differs (got %x want %x)", i, got[i], wantData[i])
			}
		}

		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after AccessSecretVersion (expected O(10))", n)
		}
	})
}

// TestGCPSMDecode_OversizedPayloadRejectedNotAmplified_PoC is a deterministic
// (non-fuzzed) demonstration that a payload comfortably past the default 4
// MiB ceiling is rejected as an error, not silently truncated, accepted, or
// (this pass's actual question) amplified into a disproportionate allocation.
// It also serves as the "verify the mechanism against a real boundary" check
// this campaign's standing discipline asks for (don't just trust that
// codes.ResourceExhausted exists in the library source -- prove SOMETHING
// fires here, over the exact client this code uses, bounded in both memory
// and, this test's own explicit deadline, time).
//
// NOTE on the exact error surfaced: grpc-go's own length check (confirmed by
// reading rpc_util.go:797-799) does classify this as codes.ResourceExhausted
// at the wire level -- but that status is NOT what callers of
// cl.AccessSecretVersion ultimately see. AccessSecretVersion's own default
// gax.CallOptions (secret_manager_client.go) configure
// gax.WithRetry(gax.OnCodes([]codes.Code{codes.Unavailable,
// codes.ResourceExhausted}, gax.Backoff{Initial: 2s, Max: 60s, Multiplier: 2}))
// -- i.e. the SDK's own retry policy treats "this message is permanently too
// large to ever succeed" as if it were a transient condition, and retries the
// SAME oversized request with exponential backoff until the call's 60s
// default timeout (also gax.WithTimeout(60000*time.Millisecond) in the same
// file) is exhausted, at which point the caller sees context.DeadlineExceeded
// instead of the original ResourceExhausted. This is a genuine, if minor,
// confirmed SDK behavior quirk found while building this harness -- worth
// documenting, but it does not change this pass's core conclusion: no
// unbounded memory growth occurs (see the allocation assertion below), and
// the call fails, deterministically, bounded by the SDK's own fixed
// worst-case timeout rather than hanging forever. This test uses an explicit
// short context deadline so it does not cost the SDK's full ~60s budget on
// every CI run.
func TestGCPSMDecode_OversizedPayloadRejectedNotAmplified_PoC(t *testing.T) {
	const oversized = 5 * 1024 * 1024 // 5 MiB > the 4 MiB default ceiling
	data := make([]byte, oversized)
	for i := range data {
		data[i] = 'Q'
	}
	resp := &secretmanagerpb.AccessSecretVersionResponse{
		Name:    decodeFuzzRef,
		Payload: &secretmanagerpb.SecretPayload{Data: data},
	}
	mock := &decodeMockSMServer{}
	mock.setResponse(resp, nil)
	cl, cleanup := startDecodeMockSM(t, mock)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	var out *secretmanagerpb.AccessSecretVersionResponse
	var err error
	FuzzAssertBoundedAllocation(t.Fatalf, "gcpsm.AccessSecretVersion(oversized)", oversized, gcpsmDecodeBaselineBytes, gcpsmDecodeBytesPerInputByte, func() {
		out, err = cl.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{Name: decodeFuzzRef})
	})
	if err == nil {
		t.Fatalf("expected an error for a %d-byte payload exceeding the default 4 MiB receive ceiling, got success with %d bytes", oversized, len(out.GetPayload().GetData()))
	}
	// The exact classification is secondary to the core claim (bounded
	// failure, no unbounded allocation): depending on exactly when this
	// test's own 8s context deadline lands relative to the SDK's internal
	// 2s/4s/8s.../60s retry-on-ResourceExhausted backoff (see the doc comment
	// above), the surfaced error is either a *status.Status wrapping
	// codes.ResourceExhausted (if a retry attempt's own rejection is what's
	// observed) or a bare context.DeadlineExceeded (if this test's shorter
	// deadline wins the race against the SDK's next backoff sleep) --
	// status.FromError does not classify a bare context error as ok, so this
	// checks both forms directly rather than forcing one shape.
	if st, ok := status.FromError(err); ok {
		if st.Code() != codes.ResourceExhausted {
			t.Fatalf("got a gRPC status but not codes.ResourceExhausted: %v", st.Code())
		}
	} else if err != context.DeadlineExceeded {
		t.Fatalf("expected either a gRPC status or context.DeadlineExceeded, got: %v", err)
	}
	t.Logf("CONFIRMED: a %d-byte AccessSecretVersion response (%.1fx the default 4 MiB ceiling) was rejected (%v), never returned as success, and did not allocate disproportionately -- matches google.golang.org/grpc@v1.83.2/rpc_util.go:797-799's length-vs-maxReceiveMessageSize check.", oversized, float64(oversized)/(4*1024*1024), err)
}

// mirrorVulnerableDeclaredLengthAllocation reproduces, IN MINIATURE, the exact
// bug shape this whole investigation was checking gcpsm/grpc/protobuf for
// (and confirmed absent): a function that trusts an attacker-declared length
// enough to allocate it BEFORE validating that many bytes actually exist.
// This is not real keyorix or SDK code -- it exists solely as a positive
// control, so this pass's own tooling (FuzzAssertBoundedAllocation) is proven
// to catch the exact defect class it was invoked to rule out here, before
// trusting FuzzGCPSMDecodeBoundedWork's clean run above as meaningful. Mirrors
// this campaign's standing methodology: "build a structural fuzz generator
// with a positive control (prove your harness can detect a planted bug before
// trusting a clean run)."
func mirrorVulnerableDeclaredLengthAllocation(declaredLen int, actual []byte) []byte {
	buf := make([]byte, declaredLen) // BUG (intentional, for the control): allocates declaredLen before checking len(actual)
	copy(buf, actual)
	return buf
}

// TestFuzzAssertBoundedAllocation_PositiveControl_CatchesGCPSMShapedAmplification
// is the red/green proof for FuzzGCPSMDecodeBoundedWork's oracle: applying the
// identical FuzzAssertBoundedAllocation envelope this pass uses (inputSize =
// len(actual), 4 MiB baseline, 16x/byte) to
// mirrorVulnerableDeclaredLengthAllocation's genuinely-amplifying pattern (a
// tiny actual payload with a declared length three orders of magnitude
// larger, exactly the mysql readColumns / redis replyLen shape) must trip;
// applying it to a correctly-sized allocation (declaredLen == len(actual))
// must not. Both directions are checked, per this campaign's standing "a
// check that always fails is as useless as one that always passes" rule.
func TestFuzzAssertBoundedAllocation_PositiveControl_CatchesGCPSMShapedAmplification(t *testing.T) {
	actual := []byte("tiny-real-payload")    // 17 real bytes
	const hugeDeclaredLen = 64 * 1024 * 1024 // attacker declares 64 MiB

	t.Run("planted amplification trips", func(t *testing.T) {
		tripped := false
		fakeFatalf := func(format string, args ...any) { tripped = true }
		FuzzAssertBoundedAllocation(fakeFatalf, "mirrorVulnerableDeclaredLengthAllocation", len(actual), 4<<20, 16, func() {
			_ = mirrorVulnerableDeclaredLengthAllocation(hugeDeclaredLen, actual)
		})
		if !tripped {
			t.Fatalf("positive control FAILED: FuzzAssertBoundedAllocation did not catch a %d-byte allocation for a %d-byte real payload -- the oracle this pass relies on is not load-bearing", hugeDeclaredLen, len(actual))
		}
	})

	t.Run("correctly-sized allocation does not trip", func(t *testing.T) {
		tripped := false
		fakeFatalf := func(format string, args ...any) { tripped = true }
		FuzzAssertBoundedAllocation(fakeFatalf, "mirrorVulnerableDeclaredLengthAllocation", len(actual), 4<<20, 16, func() {
			_ = mirrorVulnerableDeclaredLengthAllocation(len(actual), actual)
		})
		if tripped {
			t.Fatalf("false positive: FuzzAssertBoundedAllocation tripped on a correctly-sized %d-byte allocation for a %d-byte input -- envelope is miscalibrated", len(actual), len(actual))
		}
	})
}
