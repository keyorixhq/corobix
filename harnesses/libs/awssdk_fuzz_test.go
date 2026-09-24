// awssdk_fuzz_test.go — response-parsing fuzz targets for aws-sdk-go-v2's KMS and
// Secrets Manager service clients, pinned to keyorix's exact go.mod versions
// (aws-sdk-go-v2 v1.47.0, service/kms v1.60.0, service/secretsmanager v1.49.0).
//
// SCOPE AND TRUST MODEL (read this before the code below)
//
// Real keyorix call sites (confirmed via grep, not guessed):
//   - internal/crypto/awskms/awskms.go   (KMS Encrypt/Decrypt/DescribeKey — envelope
//     KEK wrapping, ADR-041)
//   - internal/connect/awssm.go          (Secrets Manager GetSecretValue — read-through
//     connector)
//   - internal/cli/secret/source_aws.go  (Secrets Manager ListSecrets+GetSecretValue —
//     CLI bulk import)
//
// Endpoint-override determination (the crux question this pass was asked to
// investigate honestly): keyorix's OWN code contains zero references to
// BaseEndpoint/AWS_ENDPOINT_URL/a config field for a custom AWS endpoint —
//
//	grep -n "BaseEndpoint|EndpointResolver|AWS_ENDPOINT_URL|endpoint_url|WithBaseEndpoint"
//	across the whole keyorix repo matches nothing in any of the three call sites
//	(and nothing anywhere in production code; the only repo hits are this
//	research clone's own fuzz test and an unrelated evidencesink/objectstore.go
//	symbol name that merely contains the substring "endpoint" by coincidence).
//
// BUT all three call sites build their client via config.LoadDefaultConfig(ctx)
// (awskms.go:65, awssm.go:98, source_aws.go:33), and the AWS SDK's own config
// resolution UNCONDITIONALLY honors the AWS_ENDPOINT_URL env var (and the
// per-service AWS_ENDPOINT_URL_KMS / AWS_ENDPOINT_URL_SECRETSMANAGER variants)
// unless AWS_IGNORE_CONFIGURED_ENDPOINT_URLS is explicitly set — which keyorix
// never sets. Traced directly in the vendored SDK:
//
//	aws-sdk-go-v2/config@v1.33.4/env_config.go:76,417,706 (awsEndpointURLEnv,
//	setStringFromEnvVal, GetServiceBaseEndpoint)
//	aws-sdk-go-v2/config@v1.33.4/resolve.go:108-129 (resolveBaseEndpoint: only
//	skipped if GetIgnoreConfiguredEndpoints is set, otherwise unconditional)
//
// So: keyorix ships no config knob for this, but an operator who can set an
// environment variable on the keyorix process (a normal deploy-time capability,
// and the standard way to point at LocalStack/MinIO-style KMS/SM-compatible
// endpoints in dev/test) CAN redirect KMS and Secrets Manager traffic to an
// arbitrary endpoint with zero keyorix code change. This is a real, SDK-native
// override path, not a hypothetical — it weakens the "always-trusted AWS
// infrastructure over TLS" prior the same way this campaign's pgx/mysql/
// redis/mongo passes found for their own drivers. It does NOT, on its own, make
// this a high-severity finding: setting an env var on the keyorix process is
// already a significant deployment-configuration privilege, comparable to many
// other more direct attacks available at that privilege level. It DOES mean the
// response-trust questions below (does keyorix verify a response actually
// pertains to what it asked for) are worth answering precisely rather than
// dismissing as inapplicable.
//
// This harness uses the SDK's own client-level BaseEndpoint option (kms.Options /
// secretsmanager.Options field, NOT a keyorix config surface) to point a real SDK
// client at an httptest.Server — the same testing-oriented mechanism keyorix's own
// committed fuzz target already uses for the identical purpose
// (internal/connect/awssm_response_fuzz_test.go, comment at its own top: "The SDK's
// BaseEndpoint option ... no production code change"). No real network call is
// made; no real AWS credentials are used (static, non-functional canary
// credentials only).
//
// WHY A MIRROR, NOT AN IMPORT: internal/crypto/awskms and internal/crypto are
// both under keyorix's internal/ tree, which Go's internal-package visibility
// rule restricts to importers rooted at the keyorix module itself — a separate
// module (this one) cannot import them at all, regardless of go.mod tricks. The
// functions below are faithful, line-cited reproductions of the real logic (as
// of keyorix commit 793fe8db, this pass's target commit) so this harness
// exercises the ACTUAL calling-code behavior, not a hypothetical stand-in. Every
// reproduced function names its source file:line so a reviewer can diff it
// directly against the real file.
package libsfuzz

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// ---------------------------------------------------------------------------
// Mirrors of keyorix internal/crypto/awskms/awskms.go and
// internal/crypto/keyprovider.go. See package doc comment above for why these
// are reproductions, not imports.
// ---------------------------------------------------------------------------

// mirrorKEKSize mirrors internal/crypto.KEKSize (32 bytes; AES-256 KEK).
const mirrorKEKSize = 32

// mirrorAWSKMSAPI mirrors awskms.go:20-24 awsKMSAPI (the Encrypt/Decrypt slice;
// DescribeKey omitted, this harness doesn't exercise key-ARN resolution).
type mirrorAWSKMSAPI interface {
	Encrypt(ctx context.Context, in *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error)
	Decrypt(ctx context.Context, in *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// mirrorAWSKMSClient mirrors awskms.go:34-40 client (fields relevant to
// Encrypt/Decrypt only — encCtx/allowFallback/fallbackHook omitted, out of scope
// for this pass; see FuzzKMSDecryptResponse's doc comment).
type mirrorAWSKMSClient struct {
	kms   mirrorAWSKMSAPI
	keyID string // pinned key ARN, mirrors client.keyID (awskms.go:36)
}

// mirrorEncrypt mirrors awskms.go:105-115 client.Encrypt VERBATIM (the
// encCtx branch is dead when encCtx is empty, so omitting it changes nothing
// observable here). NOTE the exact defect under study: out.CiphertextBlob is
// returned completely unchecked — no emptiness check, no KeyId-echo check.
func (c *mirrorAWSKMSClient) mirrorEncrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	in := &kms.EncryptInput{KeyId: &c.keyID, Plaintext: plaintext}
	out, err := c.kms.Encrypt(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("aws-kms: encrypt: %w", err)
	}
	return out.CiphertextBlob, nil // awskms.go:114 — unchecked, see finding below
}

// mirrorDecrypt mirrors awskms.go:117-148 client.Decrypt, allowFallback path
// OMITTED (allowFallback defaults false in production and is an explicit
// opt-in migration aid, not the code path under study here — including it
// would only add a second, already-understood retry branch without changing
// the response-trust question this pass investigates). NOTE the exact defect
// under study: out.Plaintext is returned completely unchecked — no emptiness
// check, no KeyId-echo check.
func (c *mirrorAWSKMSClient) mirrorDecrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	in := &kms.DecryptInput{CiphertextBlob: ciphertext, KeyId: &c.keyID}
	out, err := c.kms.Decrypt(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("aws-kms: decrypt: %w", err)
	}
	return out.Plaintext, nil // awskms.go:147 — unchecked, see finding below
}

// mirrorValidateKEK mirrors internal/crypto/keyprovider.go:35-47 validateKEK
// VERBATIM. This is the ONE downstream check that stands between a KMS
// Decrypt response and the KEK keyorix actually uses for every other secret.
func mirrorValidateKEK(key []byte, providerName string) ([]byte, error) {
	if len(key) != mirrorKEKSize {
		return nil, fmt.Errorf("%s key provider: KEK must be %d bytes, got %d", providerName, mirrorKEKSize, len(key))
	}
	var anySet byte
	for _, b := range key {
		anySet |= b
	}
	if anySet == 0 {
		return nil, fmt.Errorf("%s key provider: KEK is all-zero bytes — refusing placeholder/zeroed key material", providerName)
	}
	return key, nil
}

// ---------------------------------------------------------------------------
// Shared test plumbing
// ---------------------------------------------------------------------------

// clampHTTPStatus folds an arbitrary fuzzed int into [200,599] — deliberately
// EXCLUDING the 1xx informational range. Go's net/http server treats
// WriteHeader(1xx) as an interim response, not a final status (the handler's
// implicit final status becomes 200 once it returns without a second
// WriteHeader call), so a naive clamp landing in 100-199 makes the oracle
// compare against a status the client never actually receives as final --
// a test-harness false positive, not a product bug (caught during this pass's
// own dogfooding: see this file's development history). Mirrors keyorix's own
// internal/connect/connect_fuzz_helpers_test.go:43-51 clampHTTPStatus exactly,
// which already solved this for the same reason.
func clampHTTPStatus(status int) int {
	if status >= 200 && status <= 599 {
		return status
	}
	if status < 0 {
		status = -status
	}
	return 200 + (status % 400)
}

// guardPanic runs fn and turns any panic into a t.Fatalf, so a genuine SDK or
// mirror-code panic is reported as a fuzz crash with full context rather than
// crashing the fuzz worker opaquely.
func guardPanic(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PANIC in %s: %v", label, r)
		}
	}()
	fn()
}

// newFuzzKMSServer starts an httptest.Server that always answers with the
// given status/body, and returns a kms.Client pointed at it via BaseEndpoint —
// the SDK's own testing-oriented endpoint override (see package doc comment).
// Retries are bounded and instant so fuzzing stays fast; static, non-functional
// credentials only (no real AWS auth ever occurs).
func newFuzzKMSServer(code int, body []byte) (*kms.Client, *httptest.Server, *int32) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(code)
		_, _ = w.Write(body)
	}))
	cl := kms.New(kms.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("AKIAFUZZKMSCANARY001", "fuzzSecretAccessKeyCanaryKMS0001fuzzKey", ""),
		BaseEndpoint: aws.String(srv.URL),
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxAttempts = 2
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
		}),
	})
	return cl, srv, &hits
}

// kmsFuzzRetryCeiling is a generous margin above MaxAttempts=2 configured
// above — a bound-check, not an exact-equality check (mirrors the ceiling
// style in keyorix's own internal/connect/awssm_response_fuzz_test.go).
const kmsFuzzRetryCeiling = 6

// ---------------------------------------------------------------------------
// FuzzKMSDecryptResponse — mirrors the real call chain
// KMSKeyProvider.KEK() -> awskms.client.Decrypt() -> validateKEK()
// (internal/crypto/kms_provider.go:73-77) against a fuzzed KMS response.
// ---------------------------------------------------------------------------
func FuzzKMSDecryptResponse(f *testing.F) {
	f.Add(200, []byte(`{"Plaintext":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","KeyId":"arn:aws:kms:us-east-1:123456789012:key/requested-key-id"}`))
	f.Add(200, []byte(`{"Plaintext":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","KeyId":"arn:aws:kms:us-east-1:123456789012:key/DIFFERENT-key-not-requested"}`))
	f.Add(200, []byte(`{}`))
	f.Add(200, []byte(`{"Plaintext":""}`))
	f.Add(200, []byte(`{"Plaintext":"AAAA"}`))                                         // valid base64, wrong length (3 bytes)
	f.Add(200, []byte(`{"Plaintext":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`)) // all-zero 32 bytes
	f.Add(400, []byte(`{"__type":"InvalidCiphertextException","Message":"bad ciphertext"}`))
	f.Add(403, []byte(`{"__type":"AccessDeniedException","Message":"denied"}`))
	f.Add(500, []byte(``))
	f.Add(200, []byte(`not json`))
	f.Add(200, []byte(`{"Plaintext":"c3VwZXJzZWNyZXRrZXltYXRlcmlhbDMyYnl0ZXMhISE="}0`)) // trailing garbage after valid JSON — smithy json.Decoder leniency, see docs/findings/2026-09-20-FINDING-awssm-empty-secret-response.md for the analogous SM case
	f.Add(307, []byte(``))

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		code := clampHTTPStatus(status)
		cl, srv, hits := newFuzzKMSServer(code, body)
		defer srv.Close()

		mc := &mirrorAWSKMSClient{kms: cl, keyID: "arn:aws:kms:us-east-1:123456789012:key/requested-key-id"}

		var plaintext []byte
		var err error
		guardPanic(t, "mirrorAWSKMSClient.mirrorDecrypt", func() {
			plaintext, err = mc.mirrorDecrypt(context.Background(), []byte("some-wrapped-kek-ciphertext-bytes"))
		})

		// Oracle 1: fail-closed. Any status outside [200,300) must error.
		if (code < 200 || code >= 300) && err == nil {
			t.Fatalf("BYPASS: status %d outside [200,300) treated as success, plaintext len=%d", code, len(plaintext))
		}

		// Oracle 2: the ONE real downstream defense (validateKEK) must still
		// hold under fuzzing, not just by static reading — confirms
		// kms_provider.go:77's mitigation for short/empty/all-zero plaintext
		// is genuinely load-bearing and not itself bypassable via a crafted
		// wire response.
		if err == nil {
			_, kekErr := mirrorValidateKEK(plaintext, "aws-kms")
			wellFormed := len(plaintext) == mirrorKEKSize
			allZero := true
			for _, b := range plaintext {
				if b != 0 {
					allZero = false
					break
				}
			}
			if (!wellFormed || allZero) && kekErr == nil {
				t.Fatalf("BYPASS: validateKEK accepted malformed KEK material (len=%d, allZero=%v) derived from a fuzzed Decrypt response", len(plaintext), allZero)
			}
		}

		// Oracle 3: bounded retries (MaxAttempts=2).
		if h := atomic.LoadInt32(hits); h > kmsFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake KMS server hit %d times for a single Decrypt call", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorDecrypt (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// FuzzKMSEncryptResponse — mirrors internal/crypto/kms_provider.go's
// generateAndWrap: a fresh 32-byte KEK is wrapped via KMS Encrypt and the
// returned blob is persisted verbatim.
//
// This target's oracle intentionally DOES assert the shape that awskms.go's
// real Encrypt (awskms.go:105-115) is known, by direct source reading, not to
// check: that a 2xx response is only treated as success when it actually
// carries a non-empty CiphertextBlob. See "CONFIRMED FINDING" in this pass's
// report for the demonstrated failure and root cause.
// ---------------------------------------------------------------------------
func FuzzKMSEncryptResponse(f *testing.F) {
	f.Add(200, []byte(`{"CiphertextBlob":"d3JhcHBlZC1rZXktbWF0ZXJpYWwtYnl0ZXMh","KeyId":"arn:aws:kms:us-east-1:123456789012:key/requested-key-id"}`))
	// NOTE: three known-failing seeds ({}, CiphertextBlob:"", CiphertextBlob:null)
	// are deliberately NOT added here, mirroring this campaign's standing
	// convention (see e.g. the pgx/xrv/i18n harnesses): go test ./... replays
	// every f.Add seed as an ordinary subtest, so a hardcoded failing seed
	// would permanently red the whole module's test suite for a finding
	// that's already pinned safely elsewhere. This exact bug is recorded
	// deterministically and safely by TestKMSEncrypt_EmptyCiphertextBlob_ReturnsSuccess_PoC
	// below instead. The fuzzer independently rediscovers this class from the
	// non-crashing seeds alone within its first handful of executions.
	f.Add(400, []byte(`{"__type":"KMSInternalException","Message":"internal error"}`))
	f.Add(403, []byte(`{"__type":"AccessDeniedException","Message":"denied"}`))
	f.Add(500, []byte(``))
	f.Add(200, []byte(`not json`))
	f.Add(307, []byte(``))

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		code := clampHTTPStatus(status)
		cl, srv, hits := newFuzzKMSServer(code, body)
		defer srv.Close()

		mc := &mirrorAWSKMSClient{kms: cl, keyID: "arn:aws:kms:us-east-1:123456789012:key/requested-key-id"}

		kek := make([]byte, mirrorKEKSize)
		_, _ = rand.Read(kek)

		var wrapped []byte
		var err error
		guardPanic(t, "mirrorAWSKMSClient.mirrorEncrypt", func() {
			wrapped, err = mc.mirrorEncrypt(context.Background(), kek)
		})

		// Oracle 1: fail-closed. Any status outside [200,300) must error.
		if (code < 200 || code >= 300) && err == nil {
			t.Fatalf("BYPASS: status %d outside [200,300) treated as success, wrapped len=%d", code, len(wrapped))
		}

		// Oracle 2 (THE FINDING): a 2xx response with no usable CiphertextBlob
		// must not be treated as a successful wrap — mirrors the already-fixed
		// awssm.go SecretString=="" class of bug
		// (docs/findings/2026-09-20-FINDING-awssm-empty-secret-response.md), but
		// for Encrypt's CiphertextBlob rather than GetSecretValue's
		// SecretString. Root cause: awskms.go:110-114's client.Encrypt returns
		// out.CiphertextBlob completely unchecked. A success here, per
		// kms_provider.go:87-96, gets persisted VERBATIM to the wrapped-KEK
		// file on disk with securefiles.SecureWriteFileSync (which has no
		// length check either) -- an operator-observable "startup succeeded"
		// with an unusable, unrecoverable wrapped-KEK file for the next
		// restart.
		if code >= 200 && code < 300 && err == nil && len(wrapped) == 0 {
			t.Fatalf("BYPASS: KMS Encrypt returned success with an empty/missing CiphertextBlob (awskms.go:110-114 has no emptiness check) -- would be persisted as a corrupt wrapped-KEK file by kms_provider.go's generateAndWrap")
		}

		if h := atomic.LoadInt32(hits); h > kmsFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake KMS server hit %d times for a single Encrypt call", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorEncrypt (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// TestKMSDecrypt_KeyIdMismatchNotVerified_PoC — single-shot, deterministic
// demonstration (not fuzzed; the shape is known from source reading, this
// proves it rather than searching for it) that awskms.go's Decrypt accepts a
// well-formed, correctly-sized, non-zero plaintext WITHOUT checking that the
// response's echoed KeyId matches the KeyId that was actually requested
// (awskms.go:117-148 never reads out.KeyId at all).
//
// Concrete impact, scoped honestly: this is NOT independently exploitable over
// a trusted AWS endpoint -- real AWS KMS only ever decrypts a ciphertext with
// the CMK that encrypted it, and returns that same CMK's ARN, so a truthful
// endpoint can never produce this mismatch for a ciphertext it didn't
// originate. It matters ONLY in the operator-endpoint-override scenario
// documented in this file's package doc comment: an endpoint reachable via
// AWS_ENDPOINT_URL[_KMS] that is malicious or compromised could return
// attacker-chosen "plaintext" for ANY ciphertext blob keyorix sends it,
// regardless of which key was actually requested -- and awskms.go would accept
// it as the real KEK with no cross-check. That is an inherent limit of trusting
// a fully malicious endpoint (nothing here is specific to KeyId), not a novel
// parsing bug; recorded as a confirmed-true finding at LOW/INFORMATIONAL
// severity given the env-var privilege required to reach it.
// ---------------------------------------------------------------------------
func TestKMSDecrypt_KeyIdMismatchNotVerified_PoC(t *testing.T) {
	requestedKeyID := "arn:aws:kms:us-east-1:123456789012:key/requested-key-id"
	respondingKeyID := "arn:aws:kms:us-east-1:123456789012:key/DIFFERENT-key-attacker-controlled"
	body := fmt.Sprintf(`{"Plaintext":"c3VwZXJzZWNyZXRrZXltYXRlcmlhbDMyYnl0ZXMhISE=","KeyId":%q}`, respondingKeyID)

	cl, srv, _ := newFuzzKMSServer(200, []byte(body))
	defer srv.Close()

	mc := &mirrorAWSKMSClient{kms: cl, keyID: requestedKeyID}
	plaintext, err := mc.mirrorDecrypt(context.Background(), []byte("wrapped-kek-bytes"))
	if err != nil {
		t.Fatalf("expected mirrorDecrypt to succeed (demonstrating the gap), got error: %v", err)
	}
	if len(plaintext) != mirrorKEKSize {
		t.Fatalf("test setup bug: expected a %d-byte plaintext, got %d", mirrorKEKSize, len(plaintext))
	}
	t.Logf("CONFIRMED: Decrypt succeeded with a response KeyId (%q) that differs from the requested KeyId (%q), and awskms.go's real Decrypt has no code path that would have caught this -- it never reads out.KeyId.", respondingKeyID, requestedKeyID)
}

// ---------------------------------------------------------------------------
// TestKMSEncrypt_EmptyCiphertextBlob_ReturnsSuccess_PoC — single-shot,
// deterministic demonstration of the FuzzKMSEncryptResponse finding, isolated
// from the fuzzer's random search so it can be read and re-run independently.
// ---------------------------------------------------------------------------
func TestKMSEncrypt_EmptyCiphertextBlob_ReturnsSuccess_PoC(t *testing.T) {
	cl, srv, _ := newFuzzKMSServer(200, []byte(`{}`))
	defer srv.Close()

	mc := &mirrorAWSKMSClient{kms: cl, keyID: "arn:aws:kms:us-east-1:123456789012:key/requested-key-id"}
	kek := make([]byte, mirrorKEKSize)
	_, _ = rand.Read(kek)

	wrapped, err := mc.mirrorEncrypt(context.Background(), kek)
	if err != nil {
		t.Fatalf("expected mirrorEncrypt to return success=nil-error (demonstrating the gap), got error: %v", err)
	}
	if len(wrapped) != 0 {
		t.Fatalf("test setup bug: expected an empty wrapped blob, got %d bytes", len(wrapped))
	}
	t.Logf("CONFIRMED: Encrypt returned (wrapped=%q, err=nil) for a 2xx response with no CiphertextBlob field -- awskms.go's real Encrypt (awskms.go:110-114) has no emptiness check, and kms_provider.go's generateAndWrap would persist this empty blob to disk as the wrapped-KEK file with no length check either (securefiles.SecureWriteFileSync has none).", wrapped)
}

// ---------------------------------------------------------------------------
// FuzzSecretsManagerGetSecretValueResponse — response-parsing/no-panic check for
// the smithy-go awsJson1_1 deserializer underlying Secrets Manager
// GetSecretValue, used directly (not via a keyorix wrapper) since keyorix's OWN
// GetSecretValue call site (internal/connect/awssm.go) already has deep,
// production-committed wire-level fuzz coverage with a self-checking oracle --
// internal/connect/awssm_response_fuzz_test.go's FuzzAWSSMConnectorResponse,
// which found and closed a real bug this same pass would otherwise rediscover
// (docs/findings/2026-09-20-FINDING-awssm-empty-secret-response.md: a 2xx
// response with SecretString:"" returned success with an empty secret; fixed).
// This target instead exists to independently confirm the raw SDK deserializer
// itself never panics on malformed/truncated JSON, decoupled from any one
// caller's post-decode logic -- genuine incremental coverage, not a duplicate
// of the existing target.
// ---------------------------------------------------------------------------
func FuzzSecretsManagerGetSecretValueResponse(f *testing.F) {
	f.Add(200, []byte(`{"SecretString":"s3cr3t","Name":"fuzz/secret","ARN":"arn:aws:secretsmanager:us-east-1:123456789012:secret:fuzz/secret-AbCdEf"}`))
	f.Add(200, []byte(`{"SecretBinary":"AAEC"}`))
	f.Add(200, []byte(`{}`))
	f.Add(200, []byte(`{"SecretString":""}`))
	f.Add(400, []byte(`{"__type":"ResourceNotFoundException","Message":"not found"}`))
	f.Add(500, []byte(``))
	f.Add(200, []byte(`not json`))
	f.Add(200, []byte(`{"SecretString":"s3cr3t"`)) // truncated mid-object
	f.Add(200, []byte(`{"SecretString":`))         // truncated mid-value

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		code := clampHTTPStatus(status)
		var hits int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&hits, 1)
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			w.WriteHeader(code)
			_, _ = w.Write(body)
		}))
		defer srv.Close()

		cl := secretsmanager.New(secretsmanager.Options{
			Region:       "us-east-1",
			Credentials:  credentials.NewStaticCredentialsProvider("AKIAFUZZSMCANARY0002", "fuzzSecretAccessKeyCanarySM0002fuzzKey", ""),
			BaseEndpoint: aws.String(srv.URL),
			Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
				o.MaxAttempts = 2
				o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
			}),
		})

		var out *secretsmanager.GetSecretValueOutput
		var err error
		guardPanic(t, "secretsmanager.Client.GetSecretValue (raw SDK)", func() {
			out, err = cl.GetSecretValue(context.Background(), &secretsmanager.GetSecretValueInput{SecretId: aws.String("fuzz/secret")})
		})

		// Oracle: fail-closed at the SDK level for any non-2xx status.
		if (code < 200 || code >= 300) && err == nil {
			t.Fatalf("BYPASS: raw SDK GetSecretValue returned no error for status %d, out=%+v", code, out)
		}
		var apiErr smithyAPIErrorLike
		_ = errors.As(err, &apiErr) // best-effort; not asserted on, just exercising the error path without panicking

		if h := atomic.LoadInt32(&hits); h > kmsFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake SM server hit %d times for a single GetSecretValue call", h)
		}
	})
}

// smithyAPIErrorLike is a minimal local interface satisfied by smithy-go's
// generated API error types, used only so errors.As above has a concrete
// target type without importing smithy's api error package directly.
type smithyAPIErrorLike interface {
	error
	ErrorCode() string
}
