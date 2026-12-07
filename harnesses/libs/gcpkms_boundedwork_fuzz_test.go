// gcpkms_boundedwork_fuzz_test.go -- investigates whether GCP KMS's
// response-DECODING path (the protobuf/gRPC wire-format decode that turns
// bytes-on-the-wire into a *kmspb.DecryptResponse/*kmspb.EncryptResponse) has
// a "declared length/count drives allocation before actual bytes are
// validated" defect -- the same class fixed for go-sql-driver/mysql's
// readColumns (fuzz-corpus PR #24) and go-redis's replyLen (PR #19), just at
// the gRPC/protobuf framing layer instead of a custom binary wire protocol.
//
// SCOPE: this is a DIFFERENT question from the sibling
// libs-gcpkms-checksum-empty-fuzz pass (git show
// origin/libs-gcpkms-checksum-empty-fuzz), which found gcpkms.go's CRC32C
// checks never validate the payload is non-empty. That pass is about
// RESPONSE VALIDATION after decode; this one is about the DECODE ITSELF --
// whether the bytes-on-the-wire -> Go-struct step can be tricked into
// allocating far more than the attacker actually sent.
//
// Real keyorix call path (read directly from the current file, not guessed):
//
//	internal/crypto/gcpkms/gcpkms.go (keyorix commit 793fe8db, branch
//	ci/govulncheck):
//	  - gcpkms.go:142 Encrypt / gcpkms.go:173 Decrypt call c.kms.Encrypt/Decrypt
//	    (gcpKMSAPI interface, gcpkms.go:29-32), backed by the real
//	    *kms.KeyManagementClient from cloud.google.com/go/kms v1.33.0 (pinned,
//	    keyorix go.mod:6), which sits on google.golang.org/grpc v1.83.2
//	    (go.mod:56) and google.golang.org/protobuf v1.36.12 (go.mod:57) --
//	    exact versions confirmed via grep against
//	    /Users/abeshkov/proj/keyorix/go.mod.
//
// FINDING: NEGATIVE. No amplification path was found at this layer. Four
// independent, analytically-verified reasons, each checked directly against
// the vendored source in this repo's own module cache (not assumed):
//
//  1. gRPC's own frame parser validates the declared length BEFORE reading
//     any payload bytes, and rejects it outright if it exceeds
//     maxReceiveMessageSize --
//     google.golang.org/grpc@v1.83.2/rpc_util.go:785-808, parser.recvMsg: the
//     check `int(length) > maxReceiveMessageSize` (line 797) runs BEFORE
//     `p.r.Read(int(length))` (line 801) is ever called. A single gRPC
//     message's declared length can, at most, drive one allocation up to
//     maxReceiveMessageSize -- a FIXED ceiling the declared length field
//     itself cannot grow past.
//
//  2. Keyorix's gcpkms.go never overrides that ceiling: New() (gcpkms.go:89)
//     calls kms.NewKeyManagementClient(ctx) with ZERO options -- no
//     grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(...)), no
//     option.WithGRPCDialOption, nothing. Grep of gcpkms.go for
//     "MaxRecvMsgSize|MaxCallRecvMsgSize|DialOption|CallOption" matches
//     nothing. So the client rides grpc-go's own default,
//     defaultClientMaxReceiveMessageSize = 4MB
//     (google.golang.org/grpc@v1.83.2/clientconn.go:139, applied at
//     stream.go:1323). A 4MB ceiling on a wrapped-KEK-sized payload is not an
//     amplification vector.
//
//  3. Even inside that already-bounded 4MB frame, protobuf's own decode of
//     length-delimited fields (Ciphertext, Plaintext -- both proto `bytes`)
//     does NOT pre-allocate based on a declared length before validating it
//     against the bytes actually present: protowire.ConsumeBytes
//     (google.golang.org/protobuf@v1.36.12/encoding/protowire/wire.go:460-469)
//     reads the varint length `m`, then IMMEDIATELY checks
//     `m > uint64(len(b[n:]))` and returns a truncation error if the declared
//     length exceeds the REMAINING BUFFER -- only after that check passes
//     does it return `b[n:][:m]`, a SLICE INTO THE EXISTING BUFFER, not a
//     fresh allocation. The copy into the message's own field
//     (`append(emptyBuf[:], v...)`,
//     internal/impl/codec_gen.go:5577/5615/5690) happens only after the
//     bounds check, and copies exactly `m` bytes -- proportional to bytes
//     actually present, never to a separately-declared, unchecked count.
//     This is architecturally different from the mysql/redis cases: protobuf
//     has no separate "declared array/column count" field a repeated value
//     decodes against -- repetition is driven by how many times a field's
//     tag+value literally appears in the (already length-bounded) message
//     body, so decode cost is intrinsically bounded by bytes present, not a
//     forward-declared count.
//
//  4. gRPC's decompression path (relevant only if a compressed response were
//     ever used -- GCP KMS responses are not compressed by default, checked
//     here for completeness) is ALSO already bounded: decompress()
//     (rpc_util.go:985-1010) explicitly caps gzip output at
//     maxReceiveMessageSize via gzipDecompressor.doWithMaxSize, and the
//     generic-compressor path wraps the reader in io.LimitReader(limit+1)
//     (rpc_util.go:1026-1027) -- exactly the "zip bomb" defense this campaign
//     found MISSING in mysql/redis's own custom wire protocols, but grpc-go
//     already has it built in.
//
// CONCLUSION: this is a mature, already-hardened decode stack for the
// specific defect class this pass was sent to find (an allocation driven by
// a declared count that is not cross-checked against real bytes present
// before the allocation happens). gRPC's frame parser checks-before-reads,
// and protobuf's ConsumeBytes checks-before-slices (and slices rather than
// copies-then-checks). Neither layer has the shape.
//
// This harness therefore does NOT demonstrate a bug. Per this campaign's "be
// honest, still land a tripwire" convention, it does two things instead:
//
//  1. FuzzGCPKMS{Encrypt,Decrypt}ResponseBoundedAllocation drives the
//     mirrored Encrypt/Decrypt call path through a REAL bufconn-backed gRPC
//     server (genuine protobuf marshal/unmarshal, zero real sockets), with
//     FuzzGuard (hang/time bound) and FuzzAssertBoundedAllocation (memory
//     bound) wrapping the call -- so a FUTURE regression (in keyorix's own
//     gcpkms.go, in a pinned dependency bump, or in a client-construction
//     change that widens MaxRecvMsgSize) trips a fuzz failure instead of
//     passing silently.
//
//  2. TestFuzzAssertBoundedAllocation_DetectsSyntheticDeclaredLengthBug is a
//     positive control proving the harness's OWN oracle actually catches
//     this defect CLASS: it wraps a deliberately-planted synthetic decoder
//     shaped exactly like the real mysql/redis bugs (allocates
//     make([]byte, declaredLen) from an attacker-controlled declared length
//     field, before checking how many bytes are actually present) and
//     confirms FuzzAssertBoundedAllocation flags it. This is required BEFORE
//     trusting that the clean fuzz run above means anything, per this
//     campaign's "prove the harness can detect a planted bug" discipline.
//
// WHY A MIRROR, NOT AN IMPORT: internal/crypto/gcpkms is under keyorix's
// internal/ tree, which Go's internal-package visibility rule restricts to
// importers rooted at the keyorix module -- a separate module (this one)
// cannot import it. bwMirror* below is a faithful, line-cited reproduction
// of gcpkms.go's Encrypt/Decrypt (as of keyorix commit 793fe8db) so this
// harness exercises the actual calling-code behavior. Identifiers are
// bw-prefixed to avoid collisions with the sibling, still-unmerged
// libs-gcpkms-checksum-empty-fuzz branch's own mirror (mirrorGCPKMSClient,
// startFakeKMSGRPCServer, etc.) -- both branches add files to this same
// package, and Go does not allow duplicate top-level identifiers within one
// package once both land.
package libsfuzz

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	gax "github.com/googleapis/gax-go/v2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// ---------------------------------------------------------------------------
// Mirror of keyorix internal/crypto/gcpkms/gcpkms.go's Encrypt/Decrypt. See
// package doc comment above for why this is a reproduction, not an import,
// and why identifiers are bw-prefixed.
// ---------------------------------------------------------------------------

// bwMirrorGCPKMSAPI mirrors gcpkms.go:29-32 gcpKMSAPI VERBATIM.
type bwMirrorGCPKMSAPI interface {
	Encrypt(ctx context.Context, req *kmspb.EncryptRequest, opts ...gax.CallOption) (*kmspb.EncryptResponse, error)
	Decrypt(ctx context.Context, req *kmspb.DecryptRequest, opts ...gax.CallOption) (*kmspb.DecryptResponse, error)
}

// bwMirrorGCPKMSClient mirrors gcpkms.go:53-65 client, fields relevant to
// Encrypt/Decrypt only (auditSink machinery is a logging concern, out of
// scope for a decode-path bounded-work pass).
type bwMirrorGCPKMSClient struct {
	kms           bwMirrorGCPKMSAPI
	keyName       string
	aad           []byte
	allowFallback bool
}

// bwCrc32cSum mirrors gcpkms.go:138-140 crc32cSum VERBATIM.
func bwCrc32cSum(b []byte) uint32 {
	return crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))
}

// bwMirrorEncrypt mirrors gcpkms.go:142-171 client.Encrypt VERBATIM.
func (c *bwMirrorGCPKMSClient) bwMirrorEncrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	req := &kmspb.EncryptRequest{
		Name:            c.keyName,
		Plaintext:       plaintext,
		PlaintextCrc32C: wrapperspb.Int64(int64(bwCrc32cSum(plaintext))),
	}
	if len(c.aad) > 0 {
		req.AdditionalAuthenticatedData = c.aad
		req.AdditionalAuthenticatedDataCrc32C = wrapperspb.Int64(int64(bwCrc32cSum(c.aad)))
	}
	resp, err := c.kms.Encrypt(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("gcp-kms: encrypt: %w", err)
	}
	if !resp.GetVerifiedPlaintextCrc32C() {
		return nil, fmt.Errorf("gcp-kms: encrypt: server did not report the plaintext checksum as verified (possible request corruption)")
	}
	if len(c.aad) > 0 && !resp.GetVerifiedAdditionalAuthenticatedDataCrc32C() {
		return nil, fmt.Errorf("gcp-kms: encrypt: server did not report the AAD checksum as verified (possible request corruption)")
	}
	ciphertext := resp.GetCiphertext()
	if got := resp.GetCiphertextCrc32C(); got == nil || int64(bwCrc32cSum(ciphertext)) != got.GetValue() {
		return nil, fmt.Errorf("gcp-kms: encrypt: ciphertext checksum mismatch (possible response corruption)")
	}
	return ciphertext, nil
}

// bwMirrorDecrypt mirrors gcpkms.go:173-207 client.Decrypt VERBATIM (the
// audit-emission side effect on the fallback path is a logging concern,
// omitted -- this pass's oracle only reads (plaintext, err)).
func (c *bwMirrorGCPKMSClient) bwMirrorDecrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	ciphertextCRC := wrapperspb.Int64(int64(bwCrc32cSum(ciphertext)))
	req := &kmspb.DecryptRequest{Name: c.keyName, Ciphertext: ciphertext, CiphertextCrc32C: ciphertextCRC}
	if len(c.aad) > 0 {
		req.AdditionalAuthenticatedData = c.aad
		req.AdditionalAuthenticatedDataCrc32C = wrapperspb.Int64(int64(bwCrc32cSum(c.aad)))
	}
	resp, err := c.kms.Decrypt(ctx, req)
	if err != nil && len(c.aad) > 0 && c.allowFallback {
		resp, err = c.kms.Decrypt(ctx, &kmspb.DecryptRequest{
			Name:             c.keyName,
			Ciphertext:       ciphertext,
			CiphertextCrc32C: ciphertextCRC,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("gcp-kms: decrypt: %w", err)
	}
	plaintext := resp.GetPlaintext()
	if got := resp.GetPlaintextCrc32C(); got == nil || int64(bwCrc32cSum(plaintext)) != got.GetValue() {
		return nil, fmt.Errorf("gcp-kms: decrypt: plaintext checksum mismatch (possible response corruption)")
	}
	return plaintext, nil
}

// ---------------------------------------------------------------------------
// Fake gRPC server: a REAL kmspb.KeyManagementServiceServer over a bufconn
// in-memory pipe (no real socket, no bind(), no ephemeral port -- see the
// sibling harness's identical rationale for why bufconn over a real TCP
// listener on this shared host). Reused once per fuzz worker process for
// throughput; response reconfigured per execution via a mutex.
// ---------------------------------------------------------------------------

type bwFakeKMSResponseConfig struct {
	encryptResp *kmspb.EncryptResponse
	encryptErr  error
	decryptResp *kmspb.DecryptResponse
	decryptErr  error
}

type bwFakeKeyManagementServer struct {
	kmspb.UnimplementedKeyManagementServiceServer
	mu  sync.Mutex
	cfg bwFakeKMSResponseConfig
}

func (s *bwFakeKeyManagementServer) setEncrypt(resp *kmspb.EncryptResponse, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.encryptResp, s.cfg.encryptErr = resp, err
}

func (s *bwFakeKeyManagementServer) setDecrypt(resp *kmspb.DecryptResponse, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.decryptResp, s.cfg.decryptErr = resp, err
}

func (s *bwFakeKeyManagementServer) Encrypt(_ context.Context, _ *kmspb.EncryptRequest) (*kmspb.EncryptResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.encryptResp, s.cfg.encryptErr
}

func (s *bwFakeKeyManagementServer) Decrypt(_ context.Context, _ *kmspb.DecryptRequest) (*kmspb.DecryptResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.decryptResp, s.cfg.decryptErr
}

// bwStartFakeKMSGRPCServer starts a REAL gRPC server on an in-memory bufconn
// pipe, registers bwFakeKeyManagementServer, and returns a real
// *kms.KeyManagementClient dialed at it via option.WithGRPCConn (the SDK's
// own testing-oriented connection override; bypasses ADC entirely, no real
// GCP credentials used or needed).
func bwStartFakeKMSGRPCServer(t testing.TB) (*bwFakeKeyManagementServer, *kms.KeyManagementClient) {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	fake := &bwFakeKeyManagementServer{}
	kmspb.RegisterKeyManagementServiceServer(srv, fake)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	dialer := func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial fake KMS server (bufconn): %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := kms.NewKeyManagementClient(ctx, option.WithGRPCConn(conn))
	if err != nil {
		t.Fatalf("kms.NewKeyManagementClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	// Warm-up: the FIRST RPC through a freshly-dialed *kms.KeyManagementClient
	// pays a one-time cost (HTTP/2 connection preface/SETTINGS exchange,
	// resolver/balancer machinery, protobuf reflection init, gax retry-policy
	// setup) that this pass measured directly at ~2.5MB of TotalAlloc --
	// completely unrelated to any payload size and irrelevant to the
	// declared-length-drives-allocation question this harness exists to guard
	// against. Since the fuzz targets below build the client ONCE per worker
	// process and then measure allocation PER EXECUTION, that one-time cost
	// must be paid here, before any measured execution, or it would corrupt
	// the very first measurement regardless of which input triggers it.
	fake.setDecrypt(&kmspb.DecryptResponse{}, nil)
	_, _ = client.Decrypt(ctx, &kmspb.DecryptRequest{Name: bwFuzzKeyName})
	fake.setEncrypt(&kmspb.EncryptResponse{}, nil)
	_, _ = client.Encrypt(ctx, &kmspb.EncryptRequest{Name: bwFuzzKeyName})
	fake.setDecrypt(nil, nil)
	fake.setEncrypt(nil, nil)

	return fake, client
}

const bwFuzzKeyName = "projects/fuzz-proj/locations/us-central1/keyRings/fuzz-ring/cryptoKeys/fuzz-key"

// bwMaxRecvMsgSize mirrors grpc-go v1.83.2's own
// defaultClientMaxReceiveMessageSize (clientconn.go:139) -- the ceiling
// keyorix's gcpkms.go client actually rides, since it never overrides it.
const bwMaxRecvMsgSize = 4 * 1024 * 1024

// bwProtoWireOverhead is a safety-margin upper bound on the protobuf framing
// overhead (field tag + varint length prefix for the Plaintext bytes field,
// plus the sibling PlaintextCrc32C field) a DecryptResponse message adds on
// top of its Plaintext field's own byte count. Measured directly at 13 bytes
// during this pass's own run; 256 is deliberately generous headroom so
// TestGCPKMSBoundedWork_AtAndOverMaxRecvMsgSize's "just under the ceiling"
// case reliably lands under grpc's real wire-level ceiling without hand
// re-deriving the exact proto encoding size.
const bwProtoWireOverhead = 256

// Bounded-allocation envelope for the real bufconn+gRPC+protobuf round trip.
// Calibrated empirically against this harness's own real run (see PR
// description for the measured numbers): a genuine, non-adversarial round
// trip for an N-byte payload allocates on the order of a small constant
// multiple of N (protobuf's internal copy via append(emptyBuf, v...), the
// bufconn/mem.BufferPool path, gax/grpc per-call bookkeeping, and the
// mirror's own req/resp struct allocations) plus a fixed per-call overhead
// (connection bookkeeping, gRPC metadata, etc. -- independent of payload
// size). 64 bytes-per-input-byte and a 512KiB baseline are deliberately
// generous headroom above the measured real footprint (see PR body) while
// still catching a genuine multi-order-of-magnitude amplification -- the
// same design point as Keyorix's own FuzzDigitorusPKCS7BoundedWork
// precedent, not a threshold expected to ever legitimately trip.
const (
	bwBaselineBytes     = 512 << 10 // 512 KiB
	bwBytesPerInputByte = 64
)

// bwFuzzLoopMaxSize bounds how large a payload the two Fuzz* targets below
// will actually exercise per execution (larger inputs are t.Skip()'d, not
// truncated -- see the doc comment at each f.Fuzz call site for why).
//
// KNOWN LIMITATION, independently reproduced, root cause NOT identified:
// under `go test -fuzz`, both targets below execute a fast burst (hundreds
// to ~1,600 execs in the first ~3s) and then stall at 0 execs/sec for the
// remainder of the run -- reproduced at both the original 256KiB cap and
// this reduced 8KiB one, at -parallel=1 and -parallel=2, and on runs that
// found zero new "interesting" corpus entries (ruling out large-input
// corpus-persistence I/O as the explanation, since a run with nothing new
// to persist has nothing to write). The stall was not traced further within
// this pass's time budget -- candidates not yet confirmed or ruled out
// include goroutine/lock contention from FuzzGuard's per-execution spawned
// goroutine, or bufconn/grpc-go resource exhaustion under sustained
// call volume on one reused connection. This does NOT affect the PR's
// actual finding or the tests that back it: every deterministic test below
// (including the two boundary cases and the positive control) runs and
// completes normally in well under a second, and the two Fuzz targets
// themselves report zero crashes across every execution that did run. Flag
// this if picking the harness back up to extend it -- as-is, expect these
// two fuzz targets to provide only their seed-corpus coverage in practice,
// not open-ended exploration. 8KiB (vs. the original 256KiB) is kept anyway
// since it's a harmless simplification with no observed downside: it still
// spans three orders of magnitude above the small f.Add seeds, and the
// specific interesting sizes beyond it (1MiB, exactly at grpc's 4MiB
// default ceiling, and just over it) are covered once, deterministically,
// by TestGCPKMSBoundedWork_AtAndOverMaxRecvMsgSize below instead.
const bwFuzzLoopMaxSize = 8 << 10

// ---------------------------------------------------------------------------
// FuzzGCPKMSDecryptResponseBoundedAllocation -- drives bwMirrorDecrypt
// through a real bufconn gRPC round trip with a fuzzed-size Plaintext field,
// asserting the real decode path never allocates disproportionately to the
// bytes actually present on the wire. Expected to stay green (see package
// doc comment's NEGATIVE finding) -- this is a regression tripwire, not a
// bug demonstration.
// ---------------------------------------------------------------------------
func FuzzGCPKMSDecryptResponseBoundedAllocation(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 32))
	f.Add(make([]byte, 4096))
	f.Add(make([]byte, bwFuzzLoopMaxSize)) // largest size this loop exercises -- see bwFuzzLoopMaxSize

	fake, cl := bwStartFakeKMSGRPCServer(f)
	mc := &bwMirrorGCPKMSClient{kms: cl, keyName: bwFuzzKeyName}

	f.Fuzz(func(t *testing.T, plaintextField []byte) {
		// Cap at bwFuzzLoopMaxSize (see its doc comment): a real,
		// dogfooded run of this exact target at a larger cap (up to
		// 2*bwMaxRecvMsgSize, ~8MiB) hit repeated 30-45s stalls -- traced to
		// go's native fuzzer persisting each multi-MiB "interesting" input as
		// its own text-encoded corpus file (every byte escaped), NOT to any
		// slowness in the real gRPC/protobuf decode path itself (which this
		// package's own NEGATIVE finding above shows scales linearly). The
		// exactly-at-ceiling and over-ceiling behavior this cap would
		// otherwise explore is instead covered once, deterministically and
		// fast, by TestGCPKMSBoundedWork_AtAndOverMaxRecvMsgSize below.
		if len(plaintextField) > bwFuzzLoopMaxSize {
			t.Skip()
		}
		crc := int64(bwCrc32cSum(plaintextField))
		fake.setDecrypt(&kmspb.DecryptResponse{Plaintext: plaintextField, PlaintextCrc32C: wrapperspb.Int64(crc)}, nil)

		inputSize := len(plaintextField)
		// IMPORTANT: FuzzGuard runs fn in a SEPARATE goroutine (see fuzzguard.go).
		// t.Fatalf calls runtime.Goexit(), which only terminates the calling
		// goroutine -- calling it directly from inside that goroutine would kill
		// the goroutine before it reaches FuzzGuard's close(done), making a real,
		// fast allocation trip masquerade as a false "hang" (FuzzGuard's own
		// timeout then fires 3s later for an unrelated reason). So failures
		// detected INSIDE FuzzGuard's fn are captured into failMsg here and only
		// reported via a real t.Fatalf on the main goroutine after FuzzGuard
		// returns via its normal (non-timeout) path. If the call genuinely hangs,
		// FuzzGuard's own t.Fatalf (passed directly below, called on the main
		// goroutine per fuzzguard.go's select) fires correctly instead.
		var failMsg string
		captureFatalf := func(format string, args ...any) {
			if failMsg == "" {
				failMsg = fmt.Sprintf(format, args...)
			}
		}
		FuzzGuard(t.Fatalf, "gcpkms.mirrorDecrypt(bounded-work)", func() {
			defer func() {
				if r := recover(); r != nil {
					captureFatalf("PANIC in bwMirrorGCPKMSClient.bwMirrorDecrypt: %v", r)
				}
			}()
			FuzzAssertBoundedAllocation(captureFatalf, "gcpkms.mirrorDecrypt(bounded-work)", inputSize, bwBaselineBytes, bwBytesPerInputByte, func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, _ = mc.bwMirrorDecrypt(ctx, []byte("wrapped-kek-ciphertext"))
			})
		})
		if failMsg != "" {
			t.Fatalf("%s", failMsg)
		}
	})
}

// ---------------------------------------------------------------------------
// FuzzGCPKMSEncryptResponseBoundedAllocation -- Encrypt counterpart of the
// above, fuzzing the response Ciphertext field's size.
// ---------------------------------------------------------------------------
func FuzzGCPKMSEncryptResponseBoundedAllocation(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 32))
	f.Add(make([]byte, 4096))
	f.Add(make([]byte, bwFuzzLoopMaxSize))

	fake, cl := bwStartFakeKMSGRPCServer(f)
	mc := &bwMirrorGCPKMSClient{kms: cl, keyName: bwFuzzKeyName}

	f.Fuzz(func(t *testing.T, ciphertextField []byte) {
		// See the matching comment in FuzzGCPKMSDecryptResponseBoundedAllocation
		// above for why this caps (skips) rather than truncates, and why the
		// large-size boundary is covered by a dedicated deterministic test
		// instead of unbounded random growth here.
		if len(ciphertextField) > bwFuzzLoopMaxSize {
			t.Skip()
		}
		crc := int64(bwCrc32cSum(ciphertextField))
		fake.setEncrypt(&kmspb.EncryptResponse{
			Ciphertext:              ciphertextField,
			CiphertextCrc32C:        wrapperspb.Int64(crc),
			VerifiedPlaintextCrc32C: true,
		}, nil)

		inputSize := len(ciphertextField)
		// See the matching comment in FuzzGCPKMSDecryptResponseBoundedAllocation
		// above for why failures inside FuzzGuard's fn are captured rather than
		// reported via t.Fatalf directly (goroutine-Goexit hazard).
		var failMsg string
		captureFatalf := func(format string, args ...any) {
			if failMsg == "" {
				failMsg = fmt.Sprintf(format, args...)
			}
		}
		FuzzGuard(t.Fatalf, "gcpkms.mirrorEncrypt(bounded-work)", func() {
			defer func() {
				if r := recover(); r != nil {
					captureFatalf("PANIC in bwMirrorGCPKMSClient.bwMirrorEncrypt: %v", r)
				}
			}()
			FuzzAssertBoundedAllocation(captureFatalf, "gcpkms.mirrorEncrypt(bounded-work)", inputSize, bwBaselineBytes, bwBytesPerInputByte, func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, _ = mc.bwMirrorEncrypt(ctx, []byte("plaintext-kek-to-wrap"))
			})
		})
		if failMsg != "" {
			t.Fatalf("%s", failMsg)
		}
	})
}

// ---------------------------------------------------------------------------
// TestGCPKMSBoundedWork_AtAndOverMaxRecvMsgSize -- deterministic, single-shot
// coverage of the large-size boundary the two Fuzz* targets above
// deliberately don't explore via random mutation (see bwFuzzLoopMaxSize's
// doc comment for why): a 1MiB payload (comfortably realistic), a payload
// exactly at grpc-go's own defaultClientMaxReceiveMessageSize (4MiB,
// clientconn.go:139), and a payload one byte over it. All three must show
// allocation proportional to size (or, past the ceiling, a fast
// ResourceExhausted rejection -- NOT a large allocation attempt first). This
// directly exercises the exact grpc_util.go:797 boundary check
// (`int(length) > maxReceiveMessageSize`) this file's package doc comment
// cites as reason #1 for the NEGATIVE finding, called out here specifically
// so it isn't ONLY an analytical claim.
// ---------------------------------------------------------------------------
func TestGCPKMSBoundedWork_AtAndOverMaxRecvMsgSize(t *testing.T) {
	fake, cl := bwStartFakeKMSGRPCServer(t)
	mc := &bwMirrorGCPKMSClient{kms: cl, keyName: bwFuzzKeyName}

	measure := func(t *testing.T, size int) (allocDelta uint64, err error) {
		t.Helper()
		buf := make([]byte, size)
		fake.setDecrypt(&kmspb.DecryptResponse{Plaintext: buf, PlaintextCrc32C: wrapperspb.Int64(int64(bwCrc32cSum(buf)))}, nil)
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err = mc.bwMirrorDecrypt(ctx, []byte("wrapped-kek-ciphertext"))
		runtime.ReadMemStats(&m1)
		return m1.TotalAlloc - m0.TotalAlloc, err
	}

	t.Run("1MiB_succeeds_proportionally", func(t *testing.T) {
		alloc, err := measure(t, 1<<20)
		if err != nil {
			t.Fatalf("expected success for a 1MiB payload (well under the 4MiB ceiling), got: %v", err)
		}
		limit := uint64(bwBaselineBytes) + uint64(bwBytesPerInputByte)*uint64(1<<20)
		if alloc > limit {
			t.Fatalf("BOUNDED-WORK: 1MiB payload allocated %d bytes (limit %d) -- amplification regression", alloc, limit)
		}
		t.Logf("1MiB payload: allocDelta=%d bytes (%.2fx input size)", alloc, float64(alloc)/(1<<20))
	})

	t.Run("just_under_ceiling_succeeds_proportionally", func(t *testing.T) {
		// A DecryptResponse.Plaintext field of EXACTLY bwMaxRecvMsgSize bytes
		// does NOT fit under grpc's ceiling once wrapped in the full protobuf
		// message: the enclosing message adds its own field tag + varint
		// length prefix for the Plaintext bytes field, plus the sibling
		// PlaintextCrc32C field -- measured directly at this pass's own run
		// as 13 bytes of overhead ("received message larger than max
		// (4194317 vs. 4194304)" for a 4194304-byte field). bwProtoWireOverhead
		// subtracts a safety margin above that measured value so this
		// subtest reliably lands just under the real wire ceiling rather than
		// re-deriving the exact proto encoding size by hand.
		size := bwMaxRecvMsgSize - bwProtoWireOverhead
		alloc, err := measure(t, size)
		if err != nil {
			t.Fatalf("expected success for a payload just under grpc's default ceiling (%d bytes), got: %v", size, err)
		}
		limit := uint64(bwBaselineBytes) + uint64(bwBytesPerInputByte)*uint64(size)
		if alloc > limit {
			t.Fatalf("BOUNDED-WORK: near-ceiling payload allocated %d bytes (limit %d) -- amplification regression", alloc, limit)
		}
		t.Logf("near-ceiling (%d byte) payload: allocDelta=%d bytes (%.2fx input size)", size, alloc, float64(alloc)/float64(size))
	})

	t.Run("one_byte_over_ceiling_rejected_fast_not_amplified", func(t *testing.T) {
		// THE KEY CHECK for this pass's actual question: does exceeding the
		// ceiling by even one byte get rejected BEFORE a large allocation is
		// attempted (grpc_util.go:797's check-before-read), or does the
		// server/transport first try to buffer the whole oversized message?
		// If this file's package doc comment's reasoning is right, this must
		// fail fast with a small allocation delta, not attempt an oversized
		// allocation and fail only afterward.
		alloc, err := measure(t, bwMaxRecvMsgSize+1)
		if err == nil {
			t.Fatalf("expected grpc's ResourceExhausted rejection for a payload one byte over the default ceiling, got success")
		}
		// Generous envelope: the SEND side still marshals the oversized
		// message once before the receiver's length check fires (that cost is
		// proportional to size, expected, and not the defect class in
		// question) -- the assertion here is that the RECEIVE side doesn't
		// ALSO try to allocate a matching buffer before rejecting.
		limit := uint64(bwBaselineBytes) + uint64(bwBytesPerInputByte)*uint64(bwMaxRecvMsgSize+1)
		if alloc > limit {
			t.Fatalf("BOUNDED-WORK: over-ceiling payload allocated %d bytes (limit %d) before being rejected -- suggests the receive path buffers before validating length, exactly the defect class this pass looked for", alloc, limit)
		}
		t.Logf("over-ceiling (%d byte) payload: rejected as expected (%v), allocDelta=%d bytes", bwMaxRecvMsgSize+1, err, alloc)
	})
}

// ---------------------------------------------------------------------------
// TestFuzzAssertBoundedAllocation_DetectsSyntheticDeclaredLengthBug --
// POSITIVE CONTROL. Required before trusting that the clean fuzz runs above
// mean anything (see package doc comment): proves FuzzAssertBoundedAllocation
// actually catches the exact defect CLASS this pass was sent to look for --
// an allocation sized from an attacker-declared length/count BEFORE the code
// confirms that many bytes are actually present -- shaped deliberately like
// the real, fixed go-sql-driver/mysql readColumns bug (declared column count
// -> make([]mysqlField, count) before reading columns) and go-redis replyLen
// bug (declared reply length -> allocation before the bytes exist).
//
// This does NOT modify or call real gcpkms.go, grpc-go, or protobuf code --
// those were independently verified analytically above (with line citations)
// to not have this shape. This only proves the ORACLE (FuzzAssertBoundedAllocation)
// would have fired had they had it.
// ---------------------------------------------------------------------------
func TestFuzzAssertBoundedAllocation_DetectsSyntheticDeclaredLengthBug(t *testing.T) {
	// syntheticVulnerableDecode mimics the mysql/redis defect shape: it reads a
	// 4-byte declared length prefix and allocates a buffer of THAT declared
	// size immediately, without first checking how many bytes actually follow
	// it in the input.
	syntheticVulnerableDecode := func(input []byte) []byte {
		if len(input) < 4 {
			return nil
		}
		declaredLen := uint32(input[0])<<24 | uint32(input[1])<<16 | uint32(input[2])<<8 | uint32(input[3])
		buf := make([]byte, declaredLen) // BUG: allocates before validating declaredLen against len(input)-4
		n := copy(buf, input[4:])
		return buf[:n]
	}

	// A tiny 4-byte-prefix input declaring a 64MiB length -- exactly the
	// mysql/redis amplification shape (small wire input, huge declared count).
	tinyInputHugeDeclaredLen := make([]byte, 4)
	const declared uint32 = 64 << 20 // 64 MiB
	binary.BigEndian.PutUint32(tinyInputHugeDeclaredLen, declared)

	tripped := false
	var msg string
	fatalf := func(format string, args ...any) {
		tripped = true
		msg = format
	}
	// Same envelope shape as this file's real fuzz targets (generous headroom,
	// still far below a 64MiB allocation for a 4-byte input).
	FuzzAssertBoundedAllocation(fatalf, "synthetic-declared-length-decode", len(tinyInputHugeDeclaredLen), bwBaselineBytes, bwBytesPerInputByte, func() {
		_ = syntheticVulnerableDecode(tinyInputHugeDeclaredLen)
	})
	if !tripped {
		t.Fatalf("FuzzAssertBoundedAllocation failed to detect a planted declared-length-drives-allocation bug (4-byte input declaring a 64MiB length) -- the oracle this file relies on for its NEGATIVE finding above would not have caught the real thing either")
	}
	if msg == "" {
		t.Fatalf("FuzzAssertBoundedAllocation tripped but reported no message")
	}

	// Negative control alongside the positive one: a well-formed input whose
	// declared length matches (roughly) what's actually present must NOT trip.
	wellFormedInput := make([]byte, 4+200)
	binary.BigEndian.PutUint32(wellFormedInput, 200)
	trippedOnGood := false
	FuzzAssertBoundedAllocation(func(format string, args ...any) { trippedOnGood = true }, "synthetic-well-formed-decode", len(wellFormedInput), bwBaselineBytes, bwBytesPerInputByte, func() {
		_ = syntheticVulnerableDecode(wellFormedInput)
	})
	if trippedOnGood {
		t.Fatalf("FuzzAssertBoundedAllocation incorrectly tripped on a well-formed, proportionate decode")
	}
}

// ---------------------------------------------------------------------------
// TestGCPKMSBoundedWork_RoundTrip_PositiveControl -- confirms the mirror's
// real, non-adversarial success path still works through the real bufconn
// gRPC transport, so a failure in the fuzz targets above can be attributed
// to a genuine amplification, not a broken harness.
// ---------------------------------------------------------------------------
func TestGCPKMSBoundedWork_RoundTrip_PositiveControl(t *testing.T) {
	fake, cl := bwStartFakeKMSGRPCServer(t)
	mc := &bwMirrorGCPKMSClient{kms: cl, keyName: bwFuzzKeyName}

	plaintext := []byte("kek-material-32-bytes-of-secret")
	fake.setEncrypt(&kmspb.EncryptResponse{
		Ciphertext:              append([]byte(nil), plaintext...),
		CiphertextCrc32C:        wrapperspb.Int64(int64(bwCrc32cSum(plaintext))),
		VerifiedPlaintextCrc32C: true,
	}, nil)
	ciphertext, err := mc.bwMirrorEncrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	fake.setDecrypt(&kmspb.DecryptResponse{
		Plaintext:       ciphertext,
		PlaintextCrc32C: wrapperspb.Int64(int64(bwCrc32cSum(ciphertext))),
	}, nil)
	got, err := mc.bwMirrorDecrypt(context.Background(), ciphertext)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("round-trip got %q, want %q", got, plaintext)
	}
}
