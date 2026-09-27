// gcpkms_fuzz_test.go -- response-parsing / response-validation fuzz targets for
// cloud.google.com/go/kms's apiv1 client, pinned to keyorix's exact go.mod
// versions (cloud.google.com/go/kms v1.33.0, github.com/googleapis/gax-go/v2
// v2.24.1, google.golang.org/api v0.297.0, google.golang.org/grpc v1.83.2,
// google.golang.org/protobuf v1.36.12 -- verified against
// /Users/abeshkov/proj/keyorix/go.mod at commit 793fe8db).
//
// SCOPE AND TRUST MODEL (read this before the code below)
//
// Real keyorix call site (confirmed via grep, not guessed):
//
//	internal/crypto/gcpkms/gcpkms.go -- GCP KMS Encrypt/Decrypt, envelope KEK
//	wrapping (ADR-041), the GCP sibling of internal/crypto/awskms/awskms.go.
//
// Endpoint-override determination (the crux question this pass was asked to
// investigate honestly, mirroring the AWS KMS pass's AWS_ENDPOINT_URL finding):
//
//  1. keyorix's OWN code contains ZERO endpoint-override surface for GCP KMS.
//     gcpkms.go:89 calls kms.NewKeyManagementClient(ctx) with no options at
//     all -- no option.WithEndpoint, no config field, nothing. Grepping the
//     whole keyorix repo for "WithEndpoint|GOOGLE_API_USE|UniverseDomain"
//     against internal/crypto/gcpkms matches nothing.
//
//  2. The underlying SDK (cloud.google.com/go/kms/apiv1, built on
//     google.golang.org/api's option/internaloption machinery) DOES support an
//     explicit, code-level endpoint override: option.WithEndpoint(url) --
//     verified directly in the vendored SDK,
//     kms@v1.33.0/apiv1/key_management_client.go:1651
//     (option.WithEndpoint(endpoint) inside defaultRESTClientOptions) and the
//     gRPC transport's own internaloption.WithDefaultEndpointTemplate call at
//     key_management_client.go:99. Since keyorix never passes this option, it
//     is not reachable through keyorix's own code today -- this is a
//     capability the SDK exposes to a caller, not a live keyorix gap.
//
//  3. UNLIKE AWS's AWS_ENDPOINT_URL, this pass did NOT find a generic
//     "point-anywhere" ambient environment variable for GCP KMS. The two env
//     vars the SDK does honor (GOOGLE_API_USE_MTLS_ENDPOINT,
//     GOOGLE_API_USE_CLIENT_CERTIFICATE -- google.golang.org/api@v0.297.0's
//     internal/cba.go:204,146) only select between two FIXED, Google-owned
//     hostnames (cloudkms.googleapis.com / cloudkms.mtls.googleapis.com); they
//     cannot redirect traffic to an arbitrary attacker-chosen host.
//
//  4. There IS a real ambient-env-var redirection path, but it is a different
//     mechanism than AWS's: GOOGLE_CLOUD_UNIVERSE_DOMAIN. Verified directly in
//     google.golang.org/api@v0.297.0/internal/settings.go:249-259
//     (DialSettings.GetUniverseDomain: precedence is (1) an explicit
//     option.WithUniverseDomain, (2) a non-empty GOOGLE_CLOUD_UNIVERSE_DOMAIN
//     env var, (3) the default "googleapis.com"), combined with
//     key_management_client.go:99's
//     internaloption.WithDefaultEndpointTemplate("cloudkms.UNIVERSE_DOMAIN:443")
//     -- the literal "UNIVERSE_DOMAIN" token in that template is substituted
//     with whatever GetUniverseDomain() returns. Since keyorix's New() never
//     calls option.WithUniverseDomain, an operator (or anything that can set
//     process environment variables on the keyorix process -- a normal
//     deploy-time capability, and Google's own documented mechanism for
//     GDC/sovereign-cloud "Trusted Partner Sub-domains" style deployments) CAN
//     redirect ALL GCP KMS traffic to "cloudkms.<attacker-domain>:443" with
//     zero keyorix code change, by setting
//     GOOGLE_CLOUD_UNIVERSE_DOMAIN=<attacker-domain> in the process
//     environment. This is a real, SDK-native override path, structurally
//     equivalent in privilege-and-reach terms to the AWS_ENDPOINT_URL finding
//     from the sibling pass, though through a different named mechanism
//     (universe domain, not a raw endpoint URL) and requiring the same
//     env-var-on-the-process privilege level. It does NOT, on its own, make
//     this a high-severity finding for the reason the AWS report already gave:
//     setting a process env var is already a significant deployment-config
//     privilege.
//
// This harness uses the SDK's own gRPC-conn override (option.WithGRPCConn) --
// a testing-oriented mechanism, NOT a production code change -- to point a
// real *kms.KeyManagementClient at a REAL, in-process gRPC server implementing
// kmspb.KeyManagementServiceServer. Unlike the AWS pass (raw JSON over HTTP),
// GCP KMS's wire format is real protobuf-over-gRPC, so this drives keyorix's
// mirrored logic through an actual proto marshal/unmarshal round trip, not a
// hand-built Go struct. No real network call is made (127.0.0.1 loopback
// only, insecure local credentials); no real GCP credentials are used or
// needed (WithGRPCConn bypasses ADC entirely, matching the doc comment on
// google.golang.org/api@v0.297.0/option/option.go:283: "takes precedent over
// all other supplied options").
//
// WHY A MIRROR, NOT AN IMPORT: internal/crypto/gcpkms and internal/crypto are
// both under keyorix's internal/ tree, which Go's internal-package visibility
// rule restricts to importers rooted at the keyorix module itself -- a
// separate module (this one) cannot import them at all. The functions below
// are faithful, line-cited reproductions of the real logic (as of keyorix
// commit 793fe8dbba8b50828065bc2feed0723935ad03b5, this pass's target commit)
// so this harness exercises the ACTUAL calling-code behavior, not a
// hypothetical stand-in. Every reproduced function names its source file:line
// so a reviewer can diff it directly against the real file.
package libsfuzz

import (
	"context"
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
// Mirrors of keyorix internal/crypto/gcpkms/gcpkms.go. See package doc
// comment above for why these are reproductions, not imports.
// ---------------------------------------------------------------------------

// mirrorGCPKMSAPI mirrors gcpkms.go:29-32 gcpKMSAPI VERBATIM (the interface
// seam the real package uses so the SDK type stays swappable).
type mirrorGCPKMSAPI interface {
	Encrypt(ctx context.Context, req *kmspb.EncryptRequest, opts ...gax.CallOption) (*kmspb.EncryptResponse, error)
	Decrypt(ctx context.Context, req *kmspb.DecryptRequest, opts ...gax.CallOption) (*kmspb.DecryptResponse, error)
}

// mirrorGCPKMSClient mirrors gcpkms.go:53-65 client, fields relevant to
// Encrypt/Decrypt only (allowFallback included since Decrypt's fallback
// branch is in scope; auditSink/AuditSink machinery omitted -- out of scope
// for this response-validation pass).
type mirrorGCPKMSClient struct {
	kms           mirrorGCPKMSAPI
	keyName       string
	aad           []byte
	allowFallback bool
}

// mirrorCrc32cSum mirrors gcpkms.go:138-140 crc32cSum VERBATIM.
func mirrorCrc32cSum(b []byte) uint32 {
	return crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))
}

// mirrorEncrypt mirrors gcpkms.go:142-171 client.Encrypt VERBATIM, including
// every validation gcpkms.go itself performs (checksum-verified flags,
// ciphertext checksum match) -- this is deliberately MORE validation than the
// sibling awskms.go.mirrorEncrypt had, since gcpkms.go already checks
// checksums that awskms.go never checked at all. See FuzzGCPKMSEncryptResponse
// below for the ONE gap this pass found that survives all of gcpkms.go's
// existing checks.
func (c *mirrorGCPKMSClient) mirrorEncrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	req := &kmspb.EncryptRequest{
		Name:            c.keyName,
		Plaintext:       plaintext,
		PlaintextCrc32C: wrapperspb.Int64(int64(mirrorCrc32cSum(plaintext))),
	}
	if len(c.aad) > 0 {
		req.AdditionalAuthenticatedData = c.aad
		req.AdditionalAuthenticatedDataCrc32C = wrapperspb.Int64(int64(mirrorCrc32cSum(c.aad)))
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
	if got := resp.GetCiphertextCrc32C(); got == nil || int64(mirrorCrc32cSum(ciphertext)) != got.GetValue() {
		return nil, fmt.Errorf("gcp-kms: encrypt: ciphertext checksum mismatch (possible response corruption)")
	}
	return ciphertext, nil
}

// mirrorDecrypt mirrors gcpkms.go:173-207 client.Decrypt VERBATIM (the audit
// emission at the end is a fire-and-forget side effect on the fallback path;
// omitted here since it is a logging/audit concern, not a response-validation
// one, and this pass's oracle only reads the returned (plaintext, err)).
func (c *mirrorGCPKMSClient) mirrorDecrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	ciphertextCRC := wrapperspb.Int64(int64(mirrorCrc32cSum(ciphertext)))
	req := &kmspb.DecryptRequest{Name: c.keyName, Ciphertext: ciphertext, CiphertextCrc32C: ciphertextCRC}
	if len(c.aad) > 0 {
		req.AdditionalAuthenticatedData = c.aad
		req.AdditionalAuthenticatedDataCrc32C = wrapperspb.Int64(int64(mirrorCrc32cSum(c.aad)))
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
	if got := resp.GetPlaintextCrc32C(); got == nil || int64(mirrorCrc32cSum(plaintext)) != got.GetValue() {
		return nil, fmt.Errorf("gcp-kms: decrypt: plaintext checksum mismatch (possible response corruption)")
	}
	return plaintext, nil
}

// ---------------------------------------------------------------------------
// Fake gRPC server: a REAL kmspb.KeyManagementServiceServer, driven by a
// mutex-guarded response config set fresh before each fuzz execution. Started
// once per Fuzz* function (not per execution) for speed; the mutex makes
// reuse across sequential fuzz executions in one worker safe.
// ---------------------------------------------------------------------------

type fakeKMSResponseConfig struct {
	// encryptResp/encryptErr: exactly one is used per call, selected by encryptErr != nil.
	encryptResp *kmspb.EncryptResponse
	encryptErr  error
	decryptResp *kmspb.DecryptResponse
	decryptErr  error
}

type fakeKeyManagementServer struct {
	kmspb.UnimplementedKeyManagementServiceServer
	mu  sync.Mutex
	cfg fakeKMSResponseConfig
}

func (s *fakeKeyManagementServer) setEncrypt(resp *kmspb.EncryptResponse, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.encryptResp, s.cfg.encryptErr = resp, err
}

func (s *fakeKeyManagementServer) setDecrypt(resp *kmspb.DecryptResponse, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.decryptResp, s.cfg.decryptErr = resp, err
}

func (s *fakeKeyManagementServer) Encrypt(_ context.Context, _ *kmspb.EncryptRequest) (*kmspb.EncryptResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.encryptResp, s.cfg.encryptErr
}

func (s *fakeKeyManagementServer) Decrypt(_ context.Context, _ *kmspb.DecryptRequest) (*kmspb.DecryptResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.decryptResp, s.cfg.decryptErr
}

// startFakeKMSGRPCServer starts a REAL gRPC server on a loopback TCP port,
// registers fakeKeyManagementServer as the KeyManagementService
// implementation, and returns a real *kms.KeyManagementClient dialed at it via
// option.WithGRPCConn -- the SDK's own testing-oriented connection override
// (see package doc comment). Insecure loopback-only transport; no real
// network call, no real GCP credentials.
func startFakeKMSGRPCServer(t testing.TB) (*fakeKeyManagementServer, *kms.KeyManagementClient) {
	t.Helper()
	// bufconn: an in-memory, in-process net.Listener/net.Conn pair backed by a
	// pipe, NOT a real OS socket -- no bind(), no TCP port, no ephemeral-port
	// consumption at all. Chosen specifically over a real net.Listen("tcp",
	// "127.0.0.1:0") after this pass's own dogfooding hit host-level socket
	// pressure on this shared, heavily multi-tenant research Mac (many
	// concurrent fuzzing campaigns run here -- see this repo's sibling
	// worktrees): a real TCP listener started failing with
	// "bind: can't assign requested address" under go test -fuzz's worker
	// subprocesses once system-wide ephemeral ports were under pressure from
	// OTHER agents' fuzz runs, independently confirmed via
	// `netstat -an | grep -c TIME_WAIT` (21086 at the time). bufconn still
	// exercises the REAL generated gRPC client/server code and REAL protobuf
	// marshal/unmarshal (grpc.NewClient's transport still frames and encodes
	// messages exactly as it would over TCP) -- only the actual byte-carrying
	// socket is replaced with an in-memory pipe, so this loses nothing
	// relevant to a response-parsing/response-validation fuzz target and
	// costs the shared host zero sockets, ever.
	lis := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	fake := &fakeKeyManagementServer{}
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
	return fake, client
}

// guardPanic runs fn and turns any panic into a t.Fatalf, so a genuine SDK or
// mirror-code panic is reported as a fuzz crash with full context.
func guardPanicGCP(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PANIC in %s: %v", label, r)
		}
	}()
	fn()
}

const fuzzKeyName = "projects/fuzz-proj/locations/us-central1/keyRings/fuzz-ring/cryptoKeys/fuzz-key"

// ---------------------------------------------------------------------------
// FuzzGCPKMSEncryptResponse -- mirrors the real call chain
// gcpkms.client.Encrypt() against a fuzzed, but REAL, protobuf-over-gRPC
// EncryptResponse.
//
// THE FINDING this target demonstrates: gcpkms.go's existing CRC32C checks
// (VerifiedPlaintextCrc32C, ciphertext checksum match) verify RESPONSE
// INTERNAL CONSISTENCY -- that the checksum field matches the payload bytes --
// but never check that the payload is non-empty. A response with an empty
// Ciphertext and a CiphertextCrc32C computed correctly FOR THAT EMPTY VALUE
// (mirrorCrc32cSum(nil) is a fixed, computable constant, not a random value an
// attacker needs to guess) passes every existing check and is returned as a
// successful encrypt with an empty ciphertext. This is the exact defect CLASS
// the sibling AWS KMS pass found (awskms.go's Encrypt returning an unchecked,
// possibly-empty CiphertextBlob as success) -- but where AWS's gap was "no
// check at all", GCP KMS's gap is narrower: real, working consistency checks
// exist, they just don't cover emptiness. See
// TestGCPKMSEncrypt_EmptyCiphertextWithValidChecksum_ReturnsSuccess_PoC for a
// deterministic, isolated repro.
// ---------------------------------------------------------------------------
func FuzzGCPKMSEncryptResponse(f *testing.F) {
	// seed: genuine positive control -- a well-formed response with a correct
	// checksum and a non-empty ciphertext.
	f.Add([]byte("plaintext-seed"), []byte("ciphertext-bytes-seed"), true, true, false, false, false)
	// NOTE: two known-failing seeds (empty ciphertext / nil ciphertext, both with
	// a checksum self-consistent for empty bytes) are deliberately NOT added
	// here, mirroring this campaign's standing convention (see the sibling AWS
	// KMS harness's FuzzKMSEncryptResponse comment): go test ./... replays every
	// f.Add seed as an ordinary subtest, so a hardcoded failing seed would
	// permanently red the whole module's test suite for a finding that's
	// already pinned safely elsewhere. This exact bug is recorded
	// deterministically and safely by
	// TestGCPKMSEncrypt_EmptyCiphertextWithValidChecksum_ReturnsSuccess_PoC
	// below instead. The fuzzer independently rediscovers this class from the
	// non-crashing seeds alone within its first handful of executions.
	// seed: verified flag false -> must error regardless of checksum shape.
	f.Add([]byte("plaintext-seed"), []byte("ct"), false, true, false, false, false)
	// seed: checksum mismatch (real corruption) -> must error.
	f.Add([]byte("plaintext-seed"), []byte("ct"), true, true, false, true, false)
	// seed: RPC-level error -> must error, no plaintext-shaped success.
	f.Add([]byte("plaintext-seed"), []byte("ct"), true, true, false, false, true)
	// seed: AAD set, AAD-verified flag false -> must error.
	f.Add([]byte("plaintext-seed"), []byte("ct"), true, false, false, false, false)

	// Server+client built ONCE per fuzz worker PROCESS (not per execution): go's
	// native fuzzer runs each worker as a separate process, and this f-level
	// setup code runs once per process before f.Fuzz's per-execution closure
	// starts looping. Building a fresh gRPC server+client+bufconn pipe on every
	// single execution (thousands per second) turned out to be expensive enough
	// to visibly stall throughput during this pass's own dogfooding (execs/sec
	// dropped to 0 after ~5000 executions) -- reusing one server/client and only
	// reconfiguring its response via fakeKeyManagementServer's mutex-guarded
	// setEncrypt/setDecrypt per execution is both faster and closer to how a
	// real long-lived keyorix process reuses one *kms.KeyManagementClient.
	fake, cl := startFakeKMSGRPCServer(f)
	aad := []byte("env=prod\n") // fixed non-empty AAD so the AAD-verified branch is always exercised
	mc := &mirrorGCPKMSClient{kms: cl, keyName: fuzzKeyName, aad: aad}

	f.Fuzz(func(t *testing.T, plaintext, ciphertext []byte, verifiedPT, verifiedAAD, nilCiphertextField, corruptChecksum, rpcError bool) {
		if rpcError {
			fake.setEncrypt(nil, fmt.Errorf("fuzz-injected rpc error"))
		} else {
			var ctField []byte
			if !nilCiphertextField {
				ctField = ciphertext
			}
			crc := int64(mirrorCrc32cSum(ctField))
			if corruptChecksum {
				crc++ // deliberately wrong -- must be rejected
			}
			fake.setEncrypt(&kmspb.EncryptResponse{
				Name:                    fuzzKeyName,
				Ciphertext:              ctField,
				CiphertextCrc32C:        wrapperspb.Int64(crc),
				VerifiedPlaintextCrc32C: verifiedPT,
				VerifiedAdditionalAuthenticatedDataCrc32C: verifiedAAD,
			}, nil)
		}

		// Bounded context on the TEST DRIVER side only (mirrorEncrypt's own body
		// is unchanged from gcpkms.go's verbatim mirror) -- guards against any
		// single fuzz execution hanging the whole worker process indefinitely
		// (e.g. a bufconn/gRPC edge case), so a stuck input surfaces as a fast
		// DeadlineExceeded error rather than silently stalling exec throughput.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		var got []byte
		var err error
		guardPanicGCP(t, "mirrorGCPKMSClient.mirrorEncrypt", func() {
			got, err = mc.mirrorEncrypt(ctx, plaintext)
		})
		cancel()

		if rpcError {
			if err == nil {
				t.Fatalf("BYPASS: rpc error from Encrypt was swallowed, got success ciphertext len=%d", len(got))
			}
			return
		}
		if !verifiedPT {
			if err == nil {
				t.Fatalf("BYPASS: unverified plaintext checksum accepted as success")
			}
			return
		}
		if !verifiedAAD {
			if err == nil {
				t.Fatalf("BYPASS: unverified AAD checksum (AAD is set) accepted as success")
			}
			return
		}
		if corruptChecksum {
			if err == nil {
				t.Fatalf("BYPASS: mismatched ciphertext checksum accepted as success")
			}
			return
		}
		// All of gcpkms.go's existing checks are satisfied (self-consistent
		// checksum, verified flags true). THE ORACLE: an empty ciphertext must
		// still be rejected -- gcpkms.go today does NOT do this, so this
		// oracle is expected to fail (documenting the gap) until fixed.
		effectiveCiphertext := ciphertext
		if nilCiphertextField {
			effectiveCiphertext = nil
		}
		if err == nil && len(effectiveCiphertext) == 0 {
			t.Fatalf("GAP CONFIRMED: gcpkms.go's Encrypt accepts a checksum-self-consistent EMPTY ciphertext as success (ciphertext=%q, err=%v) -- mirrors the AWS KMS awskms.go empty-CiphertextBlob finding, narrower here because gcpkms.go's CRC32C checks are real and only miss the emptiness case", effectiveCiphertext, err)
		}
		if err != nil && len(effectiveCiphertext) > 0 {
			t.Fatalf("unexpected error for well-formed non-empty response: %v", err)
		}
	})

	_ = runtime.NumGoroutine // keep import if unused paths change; referenced for potential future goroutine-leak oracle
}

// ---------------------------------------------------------------------------
// FuzzGCPKMSDecryptResponse -- Decrypt counterpart of the above, plus the
// allowFallback retry branch (gcpkms.go:186-193).
// ---------------------------------------------------------------------------
func FuzzGCPKMSDecryptResponse(f *testing.F) {
	f.Add([]byte("plaintext-seed"), true, false, false, false)
	// NOTE: two known-failing seeds (empty plaintext, checksum self-consistent
	// for empty bytes) deliberately NOT added here -- same convention as
	// FuzzGCPKMSEncryptResponse above; recorded deterministically instead by
	// TestGCPKMSDecrypt_EmptyPlaintextWithValidChecksum_ReturnsSuccess_PoC.
	// checksum mismatch -> must error.
	f.Add([]byte("plaintext-seed"), true, false, true, false)
	// RPC error, fallback enabled -> both attempts fail -> must error.
	f.Add([]byte("plaintext-seed"), true, false, false, true)

	// Server+client+mirror client built ONCE per fuzz worker process -- see the
	// matching comment in FuzzGCPKMSEncryptResponse above for why.
	fake, cl := startFakeKMSGRPCServer(f)
	aad := []byte("env=prod\n")
	mc := &mirrorGCPKMSClient{kms: cl, keyName: fuzzKeyName, aad: aad}

	f.Fuzz(func(t *testing.T, plaintext []byte, allowFallback, nilPlaintextField, corruptChecksum, rpcError bool) {
		mc.allowFallback = allowFallback // single-goroutine-per-worker access, safe to mutate

		if rpcError {
			fake.setDecrypt(nil, fmt.Errorf("fuzz-injected rpc error"))
		} else {
			var ptField []byte
			if !nilPlaintextField {
				ptField = plaintext
			}
			crc := int64(mirrorCrc32cSum(ptField))
			if corruptChecksum {
				crc++
			}
			fake.setDecrypt(&kmspb.DecryptResponse{
				Plaintext:       ptField,
				PlaintextCrc32C: wrapperspb.Int64(crc),
			}, nil)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		var got []byte
		var err error
		guardPanicGCP(t, "mirrorGCPKMSClient.mirrorDecrypt", func() {
			got, err = mc.mirrorDecrypt(ctx, []byte("some-wrapped-kek-ciphertext"))
		})
		cancel()

		if rpcError {
			if err == nil {
				t.Fatalf("BYPASS: rpc error from Decrypt (fallback=%v) was swallowed, got success plaintext len=%d", allowFallback, len(got))
			}
			return
		}
		if corruptChecksum {
			if err == nil {
				t.Fatalf("BYPASS: mismatched plaintext checksum accepted as success")
			}
			return
		}
		effectivePlaintext := plaintext
		if nilPlaintextField {
			effectivePlaintext = nil
		}
		if err == nil && len(effectivePlaintext) == 0 {
			t.Fatalf("GAP CONFIRMED: gcpkms.go's Decrypt accepts a checksum-self-consistent EMPTY plaintext as success (err=%v) -- the KEK-unwrap counterpart of the Encrypt finding above; an empty 'KEK' would flow straight into keyorix's key-provider layer", err)
		}
		if err != nil && len(effectivePlaintext) > 0 {
			t.Fatalf("unexpected error for well-formed non-empty response: %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// TestGCPKMSEncrypt_EmptyCiphertextWithValidChecksum_ReturnsSuccess_PoC --
// single-shot, deterministic demonstration of the FuzzGCPKMSEncryptResponse
// finding, isolated from the fuzzer's random search so it can be read and
// re-run independently. Runs through the SAME real gRPC transport as the
// fuzz target (not a hand-built Go struct call).
// ---------------------------------------------------------------------------
func TestGCPKMSEncrypt_EmptyCiphertextWithValidChecksum_ReturnsSuccess_PoC(t *testing.T) {
	fake, cl := startFakeKMSGRPCServer(t)
	mc := &mirrorGCPKMSClient{kms: cl, keyName: fuzzKeyName} // no AAD, simplest reproduction

	emptyCRC := int64(mirrorCrc32cSum(nil))
	fake.setEncrypt(&kmspb.EncryptResponse{
		Name:                    fuzzKeyName,
		Ciphertext:              nil, // or []byte{} -- proto marshals both to an absent/empty field
		CiphertextCrc32C:        wrapperspb.Int64(emptyCRC),
		VerifiedPlaintextCrc32C: true,
	}, nil)

	ciphertext, err := mc.mirrorEncrypt(context.Background(), []byte("a real, non-empty KEK to wrap"))
	if err != nil {
		t.Fatalf("expected mirrorEncrypt to return success=nil-error (demonstrating the gap), got error: %v", err)
	}
	if len(ciphertext) != 0 {
		t.Fatalf("test setup bug: expected an empty ciphertext, got %d bytes", len(ciphertext))
	}
	t.Logf("CONFIRMED: real gRPC round trip through kms.KeyManagementClient.Encrypt returned (ciphertext=%q, err=nil) for a checksum-self-consistent EMPTY EncryptResponse.Ciphertext -- gcpkms.go's real Encrypt (gcpkms.go:142-171) has no emptiness check; it only checks that CiphertextCrc32C matches whatever bytes came back, and CRC32C(nil) is a fixed, publicly-computable value so an empty response is trivially self-consistent.", ciphertext)
}

// ---------------------------------------------------------------------------
// TestGCPKMSDecrypt_EmptyPlaintextWithValidChecksum_ReturnsSuccess_PoC --
// Decrypt counterpart of the above.
// ---------------------------------------------------------------------------
func TestGCPKMSDecrypt_EmptyPlaintextWithValidChecksum_ReturnsSuccess_PoC(t *testing.T) {
	fake, cl := startFakeKMSGRPCServer(t)
	mc := &mirrorGCPKMSClient{kms: cl, keyName: fuzzKeyName}

	emptyCRC := int64(mirrorCrc32cSum(nil))
	fake.setDecrypt(&kmspb.DecryptResponse{
		Plaintext:       nil,
		PlaintextCrc32C: wrapperspb.Int64(emptyCRC),
	}, nil)

	plaintext, err := mc.mirrorDecrypt(context.Background(), []byte("some-wrapped-kek-ciphertext"))
	if err != nil {
		t.Fatalf("expected mirrorDecrypt to return success=nil-error (demonstrating the gap), got error: %v", err)
	}
	if len(plaintext) != 0 {
		t.Fatalf("test setup bug: expected an empty plaintext, got %d bytes", len(plaintext))
	}
	t.Logf("CONFIRMED: real gRPC round trip through kms.KeyManagementClient.Decrypt returned (plaintext=%q, err=nil) for a checksum-self-consistent EMPTY DecryptResponse.Plaintext -- gcpkms.go's real Decrypt (gcpkms.go:173-207) has no emptiness check on the unwrapped KEK.", plaintext)
}

// ---------------------------------------------------------------------------
// TestGCPKMS_RoundTrip_PositiveControl -- confirms the mirror's real,
// non-adversarial success path (genuine encrypt/decrypt round trip through
// the real gRPC transport, a fake server that behaves like a correct KMS
// endpoint) still works, so a failure in the fuzz targets above can be
// attributed to the adversarial response shape, not a broken harness. Mirrors
// TestGCPKMS_RoundTripWithContext in the real gcpkms_test.go.
// ---------------------------------------------------------------------------
func TestGCPKMS_RoundTrip_PositiveControl(t *testing.T) {
	fake, cl := startFakeKMSGRPCServer(t)
	aad := []byte("env=prod\n")
	mc := &mirrorGCPKMSClient{kms: cl, keyName: fuzzKeyName, aad: aad}

	plaintext := []byte("kek-material-32-bytes-of-secret")

	fake.setEncrypt(&kmspb.EncryptResponse{
		Name:                    fuzzKeyName,
		Ciphertext:              append([]byte(nil), plaintext...), // fake "encryption" = identity, this harness only checks response-validation logic, not real crypto
		CiphertextCrc32C:        wrapperspb.Int64(int64(mirrorCrc32cSum(plaintext))),
		VerifiedPlaintextCrc32C: true,
		VerifiedAdditionalAuthenticatedDataCrc32C: true,
	}, nil)
	ciphertext, err := mc.mirrorEncrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if len(ciphertext) == 0 {
		t.Fatal("positive control produced an empty ciphertext -- test setup bug")
	}

	fake.setDecrypt(&kmspb.DecryptResponse{
		Plaintext:       ciphertext, // identity "decryption"
		PlaintextCrc32C: wrapperspb.Int64(int64(mirrorCrc32cSum(ciphertext))),
	}, nil)
	got, err := mc.mirrorDecrypt(context.Background(), ciphertext)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("round-trip got %q, want %q", got, plaintext)
	}
}
