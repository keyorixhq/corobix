// s3objectstore_fuzz_test.go — response-parsing fuzz targets for aws-sdk-go-v2's
// S3 service client, pinned to keyorix's exact go.mod versions (aws-sdk-go-v2
// v1.47.0, aws-sdk-go-v2/credentials v1.20.4, aws-sdk-go-v2/service/s3 v1.113.1).
//
// SCOPE AND TRUST MODEL (read this before the code below)
//
// Real keyorix call site (confirmed via grep, not guessed): the ONLY production
// file in the whole keyorix tree that imports aws-sdk-go-v2/service/s3 is
// internal/evidencesink/objectstore.go (its own header comment says so: "This
// is the ONLY file that imports the S3 SDK, keeping the dependency contained").
// It implements ObjectStore, an evidence-pack delivery target: each scheduled
// compliance/audit run PutObjects a JSON evidence pack (and, when signed, a
// detached ".sig" object) to an operator-configured bucket, optionally under
// S3 Object Lock (WORM) retention.
//
// Endpoint-override determination (the crux question this pass was asked to
// investigate honestly) -- UNLIKE the sibling AWS KMS/Secrets Manager pass
// (which found NO keyorix-side config knob and had to rely on the SDK's own
// AWS_ENDPOINT_URL env-var override), keyorix's evidencesink package DOES ship
// a first-class, explicit config surface for a custom S3-compatible endpoint:
//
//	ObjectStoreConfig.Endpoint      string  (objectstore_config.go:15) "optional
//	  custom endpoint for S3-compatible stores (MinIO/R2/…)"
//	ObjectStoreConfig.UsePathStyle  bool    (objectstore_config.go:16) "required
//	  by MinIO and some gateways"
//
// NewObjectStore (objectstore.go:143-194) validates cfg.Endpoint with
// validateObjectStoreEndpoint (objectstore.go:82-99, requires http/https + a
// hostname, deliberately does NOT block private/link-local addresses -- see
// that function's own doc comment: a self-hosted S3-compatible store
// legitimately lives on an internal address, so blocking it would break the
// primary use case) and, when set, pins the resolved endpoint host's IP at
// construction time via pinnedDialContext (objectstore.go:106-139) to close a
// DNS-rebinding gap against a long-lived client. This is a genuine, DIRECT,
// first-class trust boundary, not an indirect env-var mechanism: an operator
// routinely points this at a self-hosted MinIO/R2/B2/GCS-interop endpoint for
// on-prem or air-gapped compliance deployments -- that endpoint being
// malicious, compromised, or simply buggy is a normal adversarial model for
// this specific code path, not an edge case.
//
// THE INTEGRITY QUESTION THIS PASS WAS ASKED TO ANSWER: does keyorix verify
// PutObject/GetObject response integrity (ETag, ContentLength) or trust it
// blindly? Two source-level facts, confirmed by reading every line of
// objectstore.go and grepping the whole evidencesink package:
//
//  1. GetObject is NEVER called anywhere in evidencesink (confirmed: zero
//     hits for "GetObject" in the package). ObjectStore is write-only --
//     evidence is later pulled by a human auditor using their own S3
//     tooling, out of band, per objectstore.go's own top-of-file comment
//     ("lands in immutable / object-locked storage an auditor can pull
//     from"). So the classic "declared ContentLength vs actual bytes read"
//     bug class this campaign found repeatedly in mysql/redis/pgx's own
//     binary wire protocols DOES NOT APPLY to any keyorix code path here --
//     there is no keyorix GetObject call to have the bug in.
//  2. PutObject's response IS discarded, though: ForwardEvidence
//     (objectstore.go:198-210) reads `if _, err := o.api.PutObject(...)`
//     -- the `_` throws away the entire PutObjectOutput (ETag, VersionId,
//     everything). A 2xx HTTP status is the ONLY signal ForwardEvidence
//     ever checks before reporting the evidence pack "delivered". Confirmed
//     by grep: zero hits for "ETag"/"ContentLength"/"VersionId" anywhere in
//     the evidencesink package, including its own tests.
//
// Given fact (1), this pass cannot demonstrate a GetObject length-mismatch
// bug IN KEYORIX'S OWN CODE (there is none to find -- an honest null result,
// not a gap in this pass). FuzzS3GetObjectFraming below tests the raw SDK's
// GetObject path directly against that exact bug shape anyway, both because
// the assignment's methodology calls for it and because it independently
// answers a related, useful question: does REAL HTTP/1.1 length-framing
// itself (not any keyorix-side check) already prevent a malicious endpoint
// from making a truncated/extended object look like a complete, successful
// read at the Go net/http layer? It uses a net.Pipe()-backed connection (see
// "WHY net.Pipe, NOT httptest.Server/net.Listener" below) so the real
// http.Transport response parser -- not a mock -- enforces (or fails to
// enforce) Content-Length framing, while remaining a pure in-memory
// io.Reader/io.Writer pair with no OS socket involved at all.
//
// Fact (2) IS a real, meaningful, applicable gap given evidencesink's own
// stated purpose (tamper-evident, WORM-protected audit trail for compliance).
// FuzzS3PutObjectResponse and the deterministic PoC test below demonstrate it:
// a self-hosted S3-compatible endpoint that accepts the PUT, returns 200, but
// silently corrupts/truncates/never-durably-writes the bytes (buggy backend,
// compromised backend, or a proxy in between lying about upstream success)
// causes ForwardEvidence to report a clean delivery with zero way to detect
// the corruption until an auditor tries to read the object back -- by which
// time the "successful" scheduled run's own logs already say the evidence
// shipped. This is a DESIGN GAP (missing verification), not a memory-safety
// bug, and is scoped and reported as such.
//
// WHY A MIRROR, NOT AN IMPORT: internal/evidencesink is under keyorix's
// internal/ tree, which Go's internal-package visibility rule restricts to
// importers rooted at the keyorix module itself -- a separate module (this
// one) cannot import it at all, regardless of go.mod tricks. The functions
// below are faithful, line-cited reproductions of the real logic (as of
// keyorix commit 793fe8db, this pass's target commit) so this harness
// exercises the ACTUAL calling-code behavior, not a hypothetical stand-in.
// Every reproduced function names its source file:line so a reviewer can diff
// it directly against the real file.
//
// WHY net.Pipe/a custom http.RoundTripper, NOT httptest.Server/net.Listener:
// an EARLIER version of this harness used a fresh httptest.Server (for
// FuzzS3PutObjectResponse) and a fresh net.Listener (for the GetObject
// framing target) PER FUZZ ITERATION. Under Go's native fuzzer's default
// parallelism (one OS process per GOMAXPROCS core, each hammering its own
// fresh TCP listener + client connections thousands of times a second), this
// measurably exhausted local ephemeral TCP ports on this sandboxed macOS
// host: `go test -run ... -count=10` alone (NOT even real -fuzz mode)
// produced 3 flakes out of 10 runs, all `dial tcp 127.0.0.1:PORT: connect:
// can't assign requested address` (EADDRNOTAVAIL) -- a resource-exhaustion
// artifact of THIS TEST HARNESS's own connection churn, not an SDK or
// keyorix defect, but one that (per this campaign's shared-machine
// operating rules) risks starving unrelated concurrent sessions' network
// operations if run at full fuzz parallelism. Every target in this file was
// rewritten to use ZERO real TCP sockets: FuzzS3PutObjectResponse and the
// deterministic tests use a custom http.RoundTripper that synthesizes an
// *http.Response directly in-process (no transport-level framing is under
// test there -- ForwardEvidence discards the response regardless, per fact
// (2) above, so a mock transport changes nothing about what's being
// verified); FuzzS3GetObjectFraming specifically needs REAL HTTP/1.1 wire
// parsing (that IS what's under test), so it dials via net.Pipe() instead of
// net.Listen() -- an in-memory, unbuffered, synchronous duplex byte stream
// that Go's real http.Transport reads/writes exactly like a TCP connection,
// with no OS socket, no port, and therefore no exhaustion risk at any
// parallelism.
package libsfuzz

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// ---------------------------------------------------------------------------
// Mirror of internal/evidencesink/objectstore.go (keyorix commit 793fe8db).
// See package doc comment above for why these are reproductions, not imports.
// ---------------------------------------------------------------------------

// mirrorS3PutAPI mirrors objectstore.go:42-44 s3PutAPI verbatim.
type mirrorS3PutAPI interface {
	PutObject(ctx context.Context, in *s3.PutObjectInput, opts ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

// mirrorObjectStore mirrors objectstore.go:47-55 ObjectStore, restricted to
// the fields ForwardEvidence/putInput actually read (lockMode/retain/
// legalHold/now are part of the Object Lock branch, orthogonal to the
// response-trust question this pass studies, and omitted for that reason --
// not because they were found irrelevant, but because including them would
// only add an already-understood, unrelated feature to every fuzz case).
type mirrorObjectStore struct {
	api    mirrorS3PutAPI
	bucket string
	prefix string
}

// mirrorPutInput mirrors objectstore.go:214-229 putInput's Bucket/Key/Body/
// ContentType construction verbatim (the ObjectLockMode/LegalHold branches
// are the same orthogonal feature noted above and are omitted).
func (o *mirrorObjectStore) mirrorPutInput(key string, body io.Reader, contentType string) *s3.PutObjectInput {
	return &s3.PutObjectInput{
		Bucket:      aws.String(o.bucket),
		Key:         aws.String(key),
		Body:        body,
		ContentType: aws.String(contentType),
	}
}

// mirrorForwardEvidence mirrors objectstore.go:198-210 ForwardEvidence
// VERBATIM. THE DEFECT UNDER STUDY IS VISIBLE RIGHT HERE: the PutObjectOutput
// returned by o.api.PutObject is discarded entirely (`if _, err := ...`) --
// ETag, VersionId, and every other response field are never read or compared
// against anything uploaded. A 2xx HTTP status is the ONLY signal
// ForwardEvidence trusts that the object was durably and correctly stored.
func (o *mirrorObjectStore) mirrorForwardEvidence(ctx context.Context, name string, data []byte, signature string) error {
	key := o.prefix + name
	if _, err := o.api.PutObject(ctx, o.mirrorPutInput(key, bytes.NewReader(data), "application/json")); err != nil {
		return fmt.Errorf("evidencesink: put %s: %w", key, err)
	}
	if signature != "" {
		sigKey := key + ".sig"
		if _, err := o.api.PutObject(ctx, o.mirrorPutInput(sigKey, strings.NewReader(signature), "text/plain")); err != nil {
			return fmt.Errorf("evidencesink: put %s: %w", sigKey, err)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Shared test plumbing
// ---------------------------------------------------------------------------

// s3FuzzAccessKeyID / s3FuzzSecretKey are static, non-functional canary
// credentials -- no real AWS auth ever occurs, and (per the package doc
// comment) no real network I/O of any kind occurs either: every request in
// this file is answered either by an in-process http.RoundTripper or by a
// net.Pipe()-backed in-memory connection.
const (
	s3FuzzAccessKeyID = "AKIAFUZZS3CANARY000001"
	s3FuzzSecretKey   = "fuzzSecretAccessKeyCanaryS30001fuzzKeyABCDEF"
)

// fuzzRetryCeiling is a generous margin above the MaxAttempts=2 configured on
// the PutObject fuzz client below -- a bound-check, not an exact-equality
// check (mirrors the ceiling style used by the sibling AWS KMS/Secrets
// Manager pass's awssdk_fuzz_test.go kmsFuzzRetryCeiling).
const fuzzRetryCeiling = 6

// clampHTTPStatusS3 folds an arbitrary fuzzed int into [200,599], deliberately
// EXCLUDING the 1xx informational range -- Go's net/http server treats
// WriteHeader(1xx) as an interim response, not a final one, so a naive clamp
// landing in 100-199 would make the oracle compare against a status the
// client never actually receives as final. Mirrors keyorix's own
// internal/connect/connect_fuzz_helpers_test.go:43-51 clampHTTPStatusS3.
func clampHTTPStatusS3(status int) int {
	if status >= 200 && status <= 599 {
		return status
	}
	if status < 0 {
		status = -status
	}
	return 200 + (status % 400)
}

// clampContentLength folds an arbitrary fuzzed int into a small, mostly-
// non-negative range ([-10,20000]) so a malformed/negative Content-Length
// header gets exercised (Go's net/http rejects a negative Content-Length
// outright) without letting the fuzzer waste time constructing multi-GB
// declared lengths.
func clampContentLength(n int) int {
	if n < 0 {
		n = -n
	}
	return (n % 20011) - 10
}

// sanitizeHeaderValue strips CR/LF/NUL and caps length so a fuzzed string can
// be used as a raw HTTP header value without breaking framing in a way that
// would corrupt the harness's OWN synthesized response/request parsing --
// that would be a false crash in test plumbing, not a library finding.
func sanitizeHeaderValue(s string) string {
	if len(s) > 256 {
		s = s[:256]
	}
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0 {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// guardPanicS3 runs fn and turns any panic into a t.Fatalf, so a genuine SDK or
// mirror-code panic is reported as a fuzz crash with full context rather than
// crashing the fuzz worker opaquely.
func guardPanicS3(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PANIC in %s: %v", label, r)
		}
	}()
	fn()
}

// roundTripFunc adapts a plain function to http.RoundTripper, letting each
// fuzz target synthesize an *http.Response directly in-process -- no socket,
// no listener, no port, immune to the exhaustion issue described in the
// package doc comment.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// newFuzzS3ClientWithTransport builds an s3.Client whose HTTPClient is
// entirely in-process (rt never touches a real socket). BaseEndpoint is a
// syntactically-valid but never-dialed placeholder -- the real "server
// selection" is rt itself, exactly analogous to how objectstore.go's real
// NewObjectStore uses BaseEndpoint + a custom HTTPClient together
// (objectstore.go:176-184, for its DNS-pinning dialer).
func newFuzzS3ClientWithTransport(rt http.RoundTripper) *s3.Client {
	return s3.New(s3.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider(s3FuzzAccessKeyID, s3FuzzSecretKey, ""),
		BaseEndpoint: aws.String("http://fuzz.invalid"),
		UsePathStyle: true,
		HTTPClient:   &http.Client{Transport: rt},
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxAttempts = 2
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
		}),
	})
}

// newFuzzS3PutTransport synthesizes a PutObject response directly: a 2xx
// status carries only headers (real PutObject success responses have no
// body), any other status carries errBody as an XML-shaped error body. hits
// counts how many times the (possibly-retried) call actually invoked the
// transport.
func newFuzzS3PutTransport(code int, etag string, errBody []byte, hits *int32) roundTripFunc {
	return func(req *http.Request) (*http.Response, error) {
		atomic.AddInt32(hits, 1)
		if req.Body != nil {
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
		}
		header := make(http.Header)
		var body io.ReadCloser = http.NoBody
		if code >= 200 && code < 300 {
			if etag != "" {
				header.Set("ETag", etag)
			}
		} else {
			header.Set("Content-Type", "application/xml")
			body = io.NopCloser(bytes.NewReader(errBody))
		}
		return &http.Response{
			StatusCode: code,
			Status:     fmt.Sprintf("%d %s", code, http.StatusText(code)),
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     header,
			Body:       body,
			Request:    req,
		}, nil
	}
}

// newInMemoryFuzzS3Client is a small but genuinely-behaving fake S3, entirely
// in-process: PUT stores the request body under its path, GET serves it back
// with a real MD5-derived ETag and a correct Content-Length. Used for the
// positive control -- proving the harness's PutObject/GetObject plumbing
// itself round-trips real data correctly before any adversarial variant
// above is trusted.
func newInMemoryFuzzS3Client() *s3.Client {
	var mu sync.Mutex
	objects := map[string][]byte{}
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := make(http.Header)
		switch req.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(req.Body)
			mu.Lock()
			objects[req.URL.Path] = data
			mu.Unlock()
			sum := md5.Sum(data)
			header.Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
			return &http.Response{StatusCode: 200, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: header, Body: http.NoBody, Request: req}, nil
		case http.MethodGet:
			mu.Lock()
			data, ok := objects[req.URL.Path]
			mu.Unlock()
			if !ok {
				header.Set("Content-Type", "application/xml")
				body := io.NopCloser(bytes.NewReader([]byte(`<Error><Code>NoSuchKey</Code><Message>not found</Message></Error>`)))
				return &http.Response{StatusCode: 404, Status: "404 Not Found", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: header, Body: body, Request: req}, nil
			}
			sum := md5.Sum(data)
			header.Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
			header.Set("Content-Length", fmt.Sprintf("%d", len(data)))
			return &http.Response{StatusCode: 200, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: header, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data)), Request: req}, nil
		default:
			return &http.Response{StatusCode: 405, Status: "405 Method Not Allowed", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: header, Body: http.NoBody, Request: req}, nil
		}
	})
	return newFuzzS3ClientWithTransport(rt)
}

// newFuzzS3GetLiarClient builds an s3.Client whose Transport dials via
// net.Pipe() -- a purely in-memory, synchronous duplex connection, so REAL
// HTTP/1.1 response parsing (Go's own http.Transport/textproto reader, not a
// mock) enforces or fails to enforce Content-Length framing, while zero OS
// sockets or ports are used. The server side hand-writes a raw HTTP/1.1
// response whose declared Content-Length and actually-written body length
// can independently disagree -- simulating a malicious or buggy
// S3-compatible endpoint that lies about how many bytes it is sending, the
// exact "declared vs actual length" framing-lie shape this campaign's
// mysql/redis/pgx passes found repeatedly for THEIR wire protocols, here
// reproduced at the real HTTP layer S3 actually uses.
func newFuzzS3GetLiarClient(status int, declaredLen int, actualBody []byte, etag string) *s3.Client {
	dial := func(_ context.Context, _, _ string) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			_ = serverConn.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(serverConn)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			var resp bytes.Buffer
			fmt.Fprintf(&resp, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
			resp.WriteString("Content-Type: application/octet-stream\r\n")
			if etag != "" {
				fmt.Fprintf(&resp, "ETag: %s\r\n", etag)
			}
			fmt.Fprintf(&resp, "Content-Length: %d\r\n", declaredLen)
			resp.WriteString("Connection: close\r\n\r\n")
			resp.Write(actualBody)
			_, _ = serverConn.Write(resp.Bytes())
		}()
		return clientConn, nil
	}
	tr := &http.Transport{DialContext: dial}
	return s3.New(s3.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider(s3FuzzAccessKeyID, s3FuzzSecretKey, ""),
		BaseEndpoint: aws.String("http://fuzz.invalid"),
		UsePathStyle: true,
		HTTPClient:   &http.Client{Transport: tr},
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			// A single attempt: each fuzz iteration gets its own brand-new
			// net.Pipe (nothing to usefully retry onto), and keeping this at
			// 1 halves the goroutines spawned per fuzz iteration.
			o.MaxAttempts = 1
		}),
	})
}

// ---------------------------------------------------------------------------
// FuzzS3PutObjectResponse — mirrors the real call chain
// ObjectStore.ForwardEvidence -> s3PutAPI.PutObject against a fuzzed
// PutObject response (status, ETag header, and -- for non-2xx -- an XML
// error body). See package doc comment, fact (2): ForwardEvidence discards
// the entire PutObjectOutput, so the ETag/body content genuinely CANNOT
// change ForwardEvidence's success/failure verdict; this target's oracle is
// therefore fail-closed-on-status plus no-panic/no-retry-storm, and the
// missing-integrity-check finding itself is demonstrated deterministically
// by TestS3ForwardEvidence_DiscardsPutObjectResponse_PoC below (nothing to
// "bypass" via fuzzing when there is no check to begin with).
// ---------------------------------------------------------------------------
func FuzzS3PutObjectResponse(f *testing.F) {
	f.Add(200, `"9a0364b9e99bb480dd25e1f0284c8555"`, []byte("evidence-pack-bytes"))
	f.Add(200, ``, []byte("evidence-pack-bytes"))              // no ETag at all -- discarded either way
	f.Add(200, `"00000000000000000000000000000000"`, []byte{}) // ETag provably wrong for an empty body -- discarded either way
	f.Add(403, ``, []byte(`<Error><Code>AccessDenied</Code><Message>denied</Message></Error>`))
	f.Add(500, ``, []byte(``))
	f.Add(307, ``, []byte(``))
	f.Add(200, ``, []byte(`irrelevant-since-2xx-bodies-arent-read`))
	f.Add(400, ``, []byte(`not xml at all`))
	f.Add(400, ``, []byte(`<Error><Code>`)) // truncated mid-tag XML

	f.Fuzz(func(t *testing.T, status int, etag string, data []byte) {
		if len(data) > 8192 {
			data = data[:8192]
		}
		code := clampHTTPStatusS3(status)
		cleanETag := sanitizeHeaderValue(etag)

		var hits int32
		cl := newFuzzS3ClientWithTransport(newFuzzS3PutTransport(code, cleanETag, data, &hits))
		store := &mirrorObjectStore{api: cl, bucket: "evidence-bucket", prefix: "keyorix/evidence/"}

		var err error
		guardPanicS3(t, "mirrorObjectStore.mirrorForwardEvidence", func() {
			err = store.mirrorForwardEvidence(context.Background(), "run-42.json", data, "")
		})

		// Oracle 1: fail-closed. Any status outside [200,300) must error.
		if (code < 200 || code >= 300) && err == nil {
			t.Fatalf("BYPASS: status %d outside [200,300) treated as a successful evidence delivery", code)
		}
		// Oracle 2: no spurious failure on a genuine 2xx.
		if code >= 200 && code < 300 && err != nil {
			t.Fatalf("unexpected error for 2xx status %d: %v", code, err)
		}

		if h := atomic.LoadInt32(&hits); h > fuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake S3 transport hit %d times for a single ForwardEvidence call", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorForwardEvidence", n)
		}
	})
}

// ---------------------------------------------------------------------------
// FuzzS3GetObjectFraming — raw SDK-level (NOT a keyorix code path; see
// package doc comment fact (1): keyorix never calls GetObject) check of
// whether aws-sdk-go-v2/service/s3's GetObject, driven over a REAL HTTP/1.1
// connection (net.Pipe-backed, see "WHY net.Pipe" in the package doc
// comment), can be made to report success (nil error) with a Body that
// actually yields a different byte count than the ContentLength field it
// reports -- the HTTP-layer analogue of the "declared vs actual length" bug
// class this campaign found in mysql/redis/pgx's own binary wire protocols.
// This is intentionally a general SDK-robustness check, decoupled from any
// one keyorix caller.
// ---------------------------------------------------------------------------
func FuzzS3GetObjectFraming(f *testing.F) {
	f.Add(200, 100, []byte("short"), `"abc"`)                      // declares MORE than it actually sends
	f.Add(200, 2, []byte("this-is-longer-than-declared"), `"abc"`) // declares LESS than it actually sends
	f.Add(200, 0, []byte(""), ``)
	f.Add(200, -1, []byte("data"), ``) // malformed negative Content-Length
	f.Add(404, 20, []byte(`<Error><Code>NoSuchKey</Code></Error>`), ``)
	f.Add(200, 5, []byte("hello"), `"5d41402abc4b2a76b9719d911017c592"`) // honest, self-consistent response
	f.Add(200, 20000, []byte(""), ``)                                    // declares a lot, sends nothing
	f.Add(204, 100, []byte("0"), "0")                                    // regression seed: 204 No Content with a nonzero declared length -- see the oracle's bodylessByHTTPSpec exclusion below for why this is excluded, not a finding

	f.Fuzz(func(t *testing.T, status int, declaredLenRaw int, body []byte, etag string) {
		if len(body) > 8192 {
			body = body[:8192]
		}
		code := clampHTTPStatusS3(status)
		declaredLen := clampContentLength(declaredLenRaw)
		cleanETag := sanitizeHeaderValue(etag)

		cl := newFuzzS3GetLiarClient(code, declaredLen, body, cleanETag)

		var out *s3.GetObjectOutput
		var err error
		guardPanicS3(t, "s3.Client.GetObject (raw SDK)", func() {
			out, err = cl.GetObject(context.Background(), &s3.GetObjectInput{
				Bucket: aws.String("evidence-bucket"),
				Key:    aws.String("keyorix/evidence/run-1.json"),
			})
		})

		if err != nil {
			return // fail-closed (or a plain framing/protocol error) -- nothing further to check
		}
		defer out.Body.Close()

		var got []byte
		var readErr error
		guardPanicS3(t, "io.ReadAll(out.Body)", func() {
			got, readErr = io.ReadAll(out.Body)
		})

		declaredFromSDK := int64(-1)
		if out.ContentLength != nil {
			declaredFromSDK = *out.ContentLength
		}

		// 204 No Content and 304 Not Modified are DEFINED by HTTP (RFC 9110
		// §6.4.1) to never carry a message body, regardless of what
		// Content-Length claims -- Go's net/http correctly returns a
		// zero-length Body for both regardless of the declared header, while
		// aws-sdk-go-v2's GetObject deserializer separately (and, on its own,
		// somewhat carelessly) still copies the raw header value into
		// GetObjectOutput.ContentLength either way. That combination
		// reliably produces exactly this oracle's "mismatch" shape for any
		// non-zero declared length on either status -- CONFIRMED via fuzzing
		// (status=204, declared=90, 1-byte body -> ContentLength=90, Body
		// read 0 bytes, err=nil on both calls). This is real, demonstrated
		// SDK behavior, not a test-harness bug, but it is NOT the "declared
		// vs actual length" data-corruption bug class this target searches
		// for: no real S3-compatible server issues 204/304 for GetObject
		// success (204 is a DeleteObject-style status; 304 only occurs with
		// a conditional If-None-Match/If-Modified-Since request this target
		// never sends), and the "actual" byte count here is exactly what
		// HTTP itself defines it to be (0) -- there is no way for a
		// malicious endpoint to smuggle EXTRA bytes past this rule, only to
		// have any claimed Content-Length on these two statuses be
		// (harmlessly) wrong. Excluded from the oracle for that reason; see
		// this pass's report for the full writeup.
		bodylessByHTTPSpec := code == http.StatusNoContent || code == http.StatusNotModified

		// Oracle: whenever the read completes with NO error on a status that
		// CAN carry a body, the byte count actually delivered must match
		// what GetObjectOutput.ContentLength claims. A mismatch here would
		// mean a caller who trusts ContentLength without independently
		// checking len(bytesRead) -- exactly what keyorix's own evidencesink
		// would do if it ever grew a GetObject-based read-back path -- could
		// accept truncated or padded data as a complete, verified read.
		if !bodylessByHTTPSpec && readErr == nil && declaredFromSDK >= 0 && int64(len(got)) != declaredFromSDK {
			t.Fatalf("SILENT LENGTH MISMATCH: GetObject succeeded (err=nil), ContentLength field=%d, but Body actually yielded %d bytes with NO read error", declaredFromSDK, len(got))
		}
	})
}

// ---------------------------------------------------------------------------
// TestS3PutThenGet_PositiveControl_RoundTrips — deterministic positive
// control (methodology step 3): proves the harness's own fake-S3 plumbing
// and the real SDK genuinely round-trip data correctly, through keyorix's
// actual mirrored ForwardEvidence logic for the write half, before any
// adversarial fuzz result above is trusted. Also exercises ForwardEvidence's
// dual-object behavior (objectstore.go:203-208 — the pack AND its ".sig").
// ---------------------------------------------------------------------------
func TestS3PutThenGet_PositiveControl_RoundTrips(t *testing.T) {
	cl := newInMemoryFuzzS3Client()

	store := &mirrorObjectStore{api: cl, bucket: "evidence-bucket", prefix: "keyorix/evidence/"}
	payload := []byte(`{"run":"77","result":"pass"}`)
	if err := store.mirrorForwardEvidence(context.Background(), "run-77.json", payload, "sig-blob-xyz"); err != nil {
		t.Fatalf("mirrorForwardEvidence failed: %v", err)
	}

	out, err := cl.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: aws.String("evidence-bucket"),
		Key:    aws.String("keyorix/evidence/run-77.json"),
	})
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	defer out.Body.Close()
	got, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatalf("reading Body failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round trip mismatch: put %q, got %q", payload, got)
	}
	if out.ContentLength == nil || *out.ContentLength != int64(len(payload)) {
		t.Fatalf("ContentLength mismatch: got %v, want %d", out.ContentLength, len(payload))
	}

	sigOut, err := cl.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: aws.String("evidence-bucket"),
		Key:    aws.String("keyorix/evidence/run-77.json.sig"),
	})
	if err != nil {
		t.Fatalf("GetObject (sig) failed: %v", err)
	}
	defer sigOut.Body.Close()
	sigGot, err := io.ReadAll(sigOut.Body)
	if err != nil {
		t.Fatalf("reading sig Body failed: %v", err)
	}
	if string(sigGot) != "sig-blob-xyz" {
		t.Fatalf("sig round trip mismatch: got %q", sigGot)
	}
}

// ---------------------------------------------------------------------------
// TestS3ForwardEvidence_DiscardsPutObjectResponse_PoC — single-shot,
// deterministic demonstration (not fuzzed; the shape is known from source
// reading, this proves it rather than searching for it) of the confirmed
// finding: ForwardEvidence (objectstore.go:198-210) reports success for ANY
// 2xx PutObject response regardless of what the response actually says,
// because it never reads the PutObjectOutput at all.
// ---------------------------------------------------------------------------
func TestS3ForwardEvidence_DiscardsPutObjectResponse_PoC(t *testing.T) {
	uploaded := []byte("evidence-pack-contents-for-audit-run-77")
	wrongETag := `"00000000000000000000000000000000"` // provably NOT MD5(uploaded)
	var hits int32
	cl := newFuzzS3ClientWithTransport(newFuzzS3PutTransport(200, wrongETag, nil, &hits))

	store := &mirrorObjectStore{api: cl, bucket: "evidence-bucket", prefix: "keyorix/evidence/"}
	err := store.mirrorForwardEvidence(context.Background(), "run-77.json", uploaded, "")
	if err != nil {
		t.Fatalf("expected ForwardEvidence to report success despite a bogus ETag (demonstrating the gap), got error: %v", err)
	}

	realMD5 := md5.Sum(uploaded)
	t.Logf("CONFIRMED: ForwardEvidence returned nil error for a PutObject response whose ETag (%s) does not match MD5(uploaded)=%x -- objectstore.go's real ForwardEvidence (line 200) discards the PutObjectOutput entirely, so a corrupted/incompletely-written object at a self-hosted S3-compatible endpoint would still be reported as a successful evidence delivery.", wrongETag, hex.EncodeToString(realMD5[:]))
}

// ---------------------------------------------------------------------------
// TestS3GetObject_204NoContent_ContentLengthHeaderStillTrusted_PoC —
// single-shot, deterministic reproduction of the ONE real crash
// FuzzS3GetObjectFraming's live fuzz run found (minimized seed
// testdata/fuzz/FuzzS3GetObjectFraming/10773fb8162d42af: status=204,
// declaredLen=100 (clamped to 90), body=[]byte("0"), etag="0").
//
// ROOT CAUSE: HTTP (RFC 9110 §6.4.1) defines 204 No Content (and 304 Not
// Modified) to NEVER carry a message body, no matter what Content-Length
// says. Go's net/http correctly enforces this -- the client-visible Body
// reads back 0 bytes for a 204 regardless of the wire's declared
// Content-Length. aws-sdk-go-v2/service/s3's GetObject response
// deserializer, however, populates GetObjectOutput.ContentLength directly
// from the raw "Content-Length" response HEADER STRING with no
// status-code-aware check -- so it happily reports ContentLength=90 for a
// response whose Body it (correctly) knows is empty.
//
// SEVERITY / EXPLOITABILITY, stated precisely: this is real, demonstrated
// aws-sdk-go-v2 behavior, but it is NOT the "declared vs actual length"
// data-corruption/truncation bug class this target was built to search for.
// No genuine S3-compatible server issues 204 for a successful GetObject (204
// is what DeleteObject/AbortMultipartUpload return; 304 only occurs in
// response to a conditional If-None-Match/If-Modified-Since request, which
// this code path never sends) -- and even a fully malicious endpoint that
// DID send 204 gains nothing from it: the "actual" byte count is exactly
// what HTTP itself defines it to be (0, enforced by Go's own client), so no
// attacker-chosen bytes can hide behind the false ContentLength=90 -- only
// the metadata field itself is (harmlessly) wrong. AND keyorix's own code
// never calls GetObject at all (see package doc comment fact (1)), so this
// is a general aws-sdk-go-v2 finding, independently confirmed true, at
// INFORMATIONAL severity -- not a keyorix defect, and not independently
// exploitable for smuggling extra/different bytes past a length check.
// ---------------------------------------------------------------------------
func TestS3GetObject_204NoContent_ContentLengthHeaderStillTrusted_PoC(t *testing.T) {
	cl := newFuzzS3GetLiarClient(http.StatusNoContent, 90, []byte("0"), "")

	out, err := cl.GetObject(context.Background(), &s3.GetObjectInput{
		Bucket: aws.String("evidence-bucket"),
		Key:    aws.String("keyorix/evidence/run-1.json"),
	})
	if err != nil {
		t.Fatalf("expected GetObject to report success on 204 (demonstrating the gap), got error: %v", err)
	}
	defer out.Body.Close()

	got, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatalf("reading Body failed: %v", err)
	}

	if out.ContentLength == nil {
		t.Fatalf("test setup bug: expected a non-nil ContentLength field")
	}
	if len(got) != 0 {
		t.Fatalf("test setup bug: expected HTTP's 204 rule to force an empty body, got %d bytes", len(got))
	}
	if *out.ContentLength == 0 {
		t.Fatalf("test setup bug: expected the SDK to still echo the wire's declared (wrong) Content-Length, got 0 -- this PoC's premise no longer holds against this aws-sdk-go-v2 version")
	}

	t.Logf("CONFIRMED: GetObject on a 204 No Content response returned err=nil with GetObjectOutput.ContentLength=%d, while Body correctly (per HTTP semantics) yielded 0 bytes -- aws-sdk-go-v2/service/s3's deserializer copies the raw Content-Length header into ContentLength with no awareness that HTTP defines 204 to never carry a body.", *out.ContentLength)
}
