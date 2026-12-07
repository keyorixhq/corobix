// awsiam_fuzz_test.go — response-parsing fuzz targets for aws-sdk-go-v2's IAM
// service client, pinned to keyorix's exact go.mod version (aws-sdk-go-v2
// v1.47.0, service/iam v1.64.0, credentials v1.20.4 — see
// /Users/abeshkov/proj/keyorix/go.mod lines 13-16).
//
// SCOPE AND TRUST MODEL (read this before the code below)
//
// Real keyorix call site (confirmed via grep, not guessed):
//
//	internal/rotation/awsiam.go — AWSIAMExecutor.GenerateUpstream, the AWS IAM
//	credential-rotation executor (ADR-047): ListAccessKeys to inventory a
//	user's existing keys, CreateAccessKey to mint a fresh key pair (AWS mints
//	the secret; keyorix never supplies it), then DeleteAccessKey on every
//	prior key so only the freshly-minted one remains.
//
// Mirrored against keyorix commit 793fe8dbba8b50828065bc2feed0723935ad03b5
// (this pass's target commit, HEAD of the ci/govulncheck branch at research
// time). Every mirrored function below cites its exact source file:line so a
// reviewer can diff it directly against the real file.
//
// WHY A MIRROR, NOT AN IMPORT: internal/rotation is under keyorix's internal/
// tree, which Go's internal-package visibility rule restricts to importers
// rooted at the keyorix module itself — a separate module (this one) cannot
// import it at all, regardless of go.mod tricks. The functions below are
// faithful, line-cited reproductions of the real logic, so this harness
// exercises the ACTUAL calling-code behavior, not a hypothetical stand-in.
// allowedRefs/prefixAllowed gating (awsiam.go:79-89, rotation.go:106-121) is
// DELIBERATELY OMITTED — it is a caller-identity authorization gate, not part
// of the IAM response-parsing/trust question this pass investigates, and
// omitting it doesn't change any of the response-handling code paths below.
//
// ENDPOINT-OVERRIDE DETERMINATION (same question this campaign's other AWS
// SDK passes were asked to answer honestly, now for IAM specifically):
// keyorix's awsiam.go builds its client via awsconfig.LoadDefaultConfig(ctx,
// opts...) (awsiam.go:68, opts only ever adds WithRegion) with zero
// keyorix-side BaseEndpoint/EndpointResolver override of its own. The AWS SDK
// config package's own endpoint resolution is what actually decides this, and
// it is NOT KMS/SecretsManager-specific — it is keyed by the service's SDK ID
// generically:
//
//	aws-sdk-go-v2/config@v1.33.4/env_config.go:706 GetServiceBaseEndpoint —
//	  looks up os.Getenv("AWS_ENDPOINT_URL_" + normalizeEnv(sdkID))
//	aws-sdk-go-v2/service/iam@v1.64.0/api_client.go:32 — const ServiceID = "IAM"
//
// So AWS_ENDPOINT_URL_IAM (and the generic AWS_ENDPOINT_URL) redirect IAM
// traffic exactly the same way AWS_ENDPOINT_URL_KMS/_SECRETSMANAGER do for
// their services — confirmed by direct source reading, not by analogy alone.
// IAM is nominally a global-endpoint service, which makes this MORE notable
// than for a regional service: there is no "wrong region" tell an operator
// might notice, so a redirected IAM endpoint is a straightforward drop-in.
// This still requires the same environment-variable-on-the-keyorix-process
// privilege the sibling KMS/SM/STS passes already scoped as a real-but-
// deployment-privileged path, not a network-position attack — flagged here so
// the response-trust findings below are read with the right severity context.
//
// This harness uses the SDK's own client-level HTTPClient/BaseEndpoint
// options (iam.Options fields, not a keyorix config surface) to point a real
// SDK client at an in-process http.RoundTripper backed by
// httptest.NewRecorder() -- deliberately NOT httptest.NewServer (a real
// loopback TCP listener); see scriptedIAMRoundTripper's doc comment below for
// why a real listener is unsafe at fuzzing scale. No real network call is
// made; no real AWS credentials are used (static, non-functional canary
// credentials only).
//
// PROTOCOL: IAM uses the AWS "query" protocol with XML responses (like STS),
// NOT the awsJson1.1 protocol KMS/SecretsManager use. Confirmed directly in
// the vendored deserializer:
//
//	aws-sdk-go-v2/service/iam@v1.64.0/deserializers.go:12 imports
//	  awsxml "github.com/aws/aws-sdk-go-v2/aws/protocol/xml"
//	deserializers.go:1018-1040 (awsAwsquery_deserializeOpCreateAccessKey):
//	  reads the raw body with encoding/xml, calls smithyxml.FetchRootElement
//	  (any root tag name is accepted — it's discarded), then
//	  decoder.GetElement("CreateAccessKeyResult") to find the payload by name.
//	  An empty body (io.EOF) returns (out, metadata, nil) — i.e. SUCCESS with
//	  a completely zero-value CreateAccessKeyOutput (AccessKey == nil).
//
// THE CORE FINDING THIS FILE DEMONSTRATES: smithy-go's XML NodeDecoder.Value()
// (smithy-go@v1.28.1/encoding/xml/xml_decoder.go:106-124) returns
// ([]byte{}, nil) — a non-nil, empty byte slice — for a self-closing or
// explicitly-empty leaf element (e.g. <AccessKeyId></AccessKeyId> or
// <AccessKeyId/>). The generated deserializer's own emptiness test is
// `if val == nil { break }` (deserializers.go:21114-21116, the AccessKeyId
// case inside awsAwsquery_deserializeDocumentAccessKey) — and []byte{} is NOT
// nil, so this test passes it through: `sv.AccessKeyId = ptr.String("")`. The
// same shape applies to SecretAccessKey. So a 2xx CreateAccessKey response
// that has a well-formed <AccessKey> element with an EMPTY (not absent)
// AccessKeyId or SecretAccessKey child produces a *CreateAccessKeyOutput with
// AccessKey non-nil, AccessKey.AccessKeyId non-nil (pointing to ""), and/or
// AccessKey.SecretAccessKey non-nil (pointing to "").
//
// awsiam.go:143's own defense against exactly this class of bug — CONFIRMED
// PRESENT, not absent — is:
//
//	if created.AccessKey == nil || created.AccessKey.AccessKeyId == nil || created.AccessKey.SecretAccessKey == nil {
//		return "", fmt.Errorf("aws-iam: create access key for %q returned no credential", ref)
//	}
//
// This is a NIL check, not an EMPTINESS check. It correctly catches an absent
// <AccessKey> element or an absent <AccessKeyId>/<SecretAccessKey> child
// (both produce a true Go nil per the "default: skip" / "case not matched"
// paths in the deserializer). It does NOT catch a *present-but-empty* child
// element, because that decodes to a non-nil pointer to "". CONFIRMED FINDING
// (see FuzzIAMCreateAccessKeyResponse and the deterministic PoC test below):
// a CreateAccessKey response with <AccessKeyId></AccessKeyId> (empty) and a
// well-formed SecretAccessKey, or vice versa, is accepted by awsiam.go:143's
// check and returned as a SUCCESSFUL rotation whose JSON payload
// (awsiam.go:148-151) carries an empty "access_key_id" or
// "secret_access_key" string — a rotation the caller believes succeeded while
// the actual usable credential material was never captured. THIS IS A REAL
// GAP IN KEYORIX'S OWN CODE (awsiam.go:143), not a library defect — the SDK's
// XML decoding behavior (empty element -> non-nil empty-string pointer) is
// standard, documented smithy-go behavior, not a bug in the SDK itself.
package libsfuzz

import (
	"context"
	"encoding/json"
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
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// ---------------------------------------------------------------------------
// Mirrors of keyorix internal/rotation/awsiam.go and internal/rotation/rotation.go.
// See package doc comment above for why these are reproductions, not imports,
// and for the target commit these were mirrored against.
// ---------------------------------------------------------------------------

// mirrorIAMAPI mirrors awsiam.go:28-32 iamAPI verbatim.
type mirrorIAMAPI interface {
	ListAccessKeys(ctx context.Context, in *iam.ListAccessKeysInput, opts ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error)
	CreateAccessKey(ctx context.Context, in *iam.CreateAccessKeyInput, opts ...func(*iam.Options)) (*iam.CreateAccessKeyOutput, error)
	DeleteAccessKey(ctx context.Context, in *iam.DeleteAccessKeyInput, opts ...func(*iam.Options)) (*iam.DeleteAccessKeyOutput, error)
}

// mirrorPartialRotationErrorAWSIAM mirrors rotation.go:23-29 PartialRotationError verbatim.
type mirrorPartialRotationErrorAWSIAM struct {
	Value string
	Err   error
}

func (e *mirrorPartialRotationErrorAWSIAM) Error() string { return e.Err.Error() }
func (e *mirrorPartialRotationErrorAWSIAM) Unwrap() error { return e.Err }

// mirrorEvictableAccessKey mirrors awsiam.go:184-200 evictableAccessKey VERBATIM.
func mirrorEvictableAccessKey(keys []iamtypes.AccessKeyMetadata) string {
	victim := ""
	var oldest *time.Time
	for _, k := range keys {
		if k.AccessKeyId == nil {
			continue
		}
		if k.Status == iamtypes.StatusTypeInactive {
			return *k.AccessKeyId
		}
		if oldest == nil || (k.CreateDate != nil && k.CreateDate.Before(*oldest)) {
			victim = *k.AccessKeyId
			oldest = k.CreateDate
		}
	}
	return victim
}

// mirrorDeleteKey mirrors awsiam.go:202-210 AWSIAMExecutor.deleteKey VERBATIM.
func mirrorDeleteKey(ctx context.Context, cl mirrorIAMAPI, user, keyID string) error {
	if _, err := cl.DeleteAccessKey(ctx, &iam.DeleteAccessKeyInput{
		UserName:    aws.String(user),
		AccessKeyId: aws.String(keyID),
	}); err != nil {
		return fmt.Errorf("aws-iam: delete access key %s for %q: %w", keyID, user, err)
	}
	return nil
}

// mirrorGenerateUpstreamAWSIAM mirrors awsiam.go:100-178 (the body of
// AWSIAMExecutor.GenerateUpstream AFTER the ref=="" and allowedRefs checks at
// awsiam.go:79-89, which are caller-identity authorization gating, not
// response-parsing, and are deliberately omitted per the package doc
// comment). Every remaining line matches the real function 1:1, including
// the exact nil-check at awsiam.go:143 under study.
func mirrorGenerateUpstreamAWSIAM(ctx context.Context, cl mirrorIAMAPI, ref string) (string, error) {
	// awsiam.go:105-108
	list, err := cl.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(ref)})
	if err != nil {
		return "", fmt.Errorf("aws-iam: list access keys for %q: %w", ref, err)
	}
	// awsiam.go:109-114
	prior := make([]string, 0, len(list.AccessKeyMetadata))
	for _, k := range list.AccessKeyMetadata {
		if k.AccessKeyId != nil {
			prior = append(prior, *k.AccessKeyId)
		}
	}
	// awsiam.go:122-137
	if len(prior) >= 2 {
		victim := mirrorEvictableAccessKey(list.AccessKeyMetadata)
		if victim == "" {
			victim = prior[0]
		}
		if err := mirrorDeleteKey(ctx, cl, ref, victim); err != nil {
			return "", err
		}
		filtered := prior[:0]
		for _, id := range prior {
			if id != victim {
				filtered = append(filtered, id)
			}
		}
		prior = filtered
	}

	// awsiam.go:139-145 — THE CHECK UNDER STUDY
	created, err := cl.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String(ref)})
	if err != nil {
		return "", fmt.Errorf("aws-iam: create access key for %q: %w", ref, err)
	}
	if created.AccessKey == nil || created.AccessKey.AccessKeyId == nil || created.AccessKey.SecretAccessKey == nil {
		return "", fmt.Errorf("aws-iam: create access key for %q returned no credential", ref)
	}
	newID := *created.AccessKey.AccessKeyId

	// awsiam.go:148-154
	out, err := json.Marshal(map[string]string{
		"access_key_id":     newID,
		"secret_access_key": *created.AccessKey.SecretAccessKey,
	})
	if err != nil {
		return "", fmt.Errorf("aws-iam: marshal credential: %w", err)
	}

	// awsiam.go:163-177
	var undeleted []string
	var lastErr error
	for _, id := range prior {
		if derr := mirrorDeleteKey(ctx, cl, ref, id); derr != nil {
			undeleted = append(undeleted, id)
			lastErr = derr
		}
	}
	if len(undeleted) > 0 {
		return "", &mirrorPartialRotationErrorAWSIAM{
			Value: string(out),
			Err: fmt.Errorf("aws-iam: rotated %q but failed to delete prior access key(s) %v (the old credential is still live and must be removed manually): %w",
				ref, undeleted, lastErr),
		}
	}
	return string(out), nil
}

// ---------------------------------------------------------------------------
// Shared test plumbing
// ---------------------------------------------------------------------------

// clampHTTPStatusAWSIAM folds an arbitrary fuzzed int into [200,599], deliberately
// EXCLUDING the 1xx informational range (Go's net/http server treats
// WriteHeader(1xx) as interim, not final -- see the equivalent helper in the
// sibling KMS/SM harness and in keyorix's own
// internal/connect/connect_fuzz_helpers_test.go:43-51 for the same reasoning).
func clampHTTPStatusAWSIAM(status int) int {
	if status >= 200 && status <= 599 {
		return status
	}
	if status < 0 {
		status = -status
	}
	return 200 + (status % 400)
}

// guardPanicAWSIAM runs fn and turns any panic into a t.Fatalf, so a genuine SDK or
// mirror-code panic is reported as a fuzz crash with full context.
func guardPanicAWSIAM(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PANIC in %s: %v", label, r)
		}
	}()
	fn()
}

// iamScriptedResponse is one canned (status, body) pair the fake IAM server
// serves for one HTTP hit, matched by request order.
type iamScriptedResponse struct {
	status int
	body   []byte
}

// scriptedIAMRoundTripper is an in-process http.RoundTripper that answers
// each request from script in order (the last entry repeats if more requests
// arrive than scripted responses) via httptest.NewRecorder() -- NO real OS
// socket, TCP connection, or listening port is ever created. This matters at
// fuzzing scale: an earlier version of this harness used httptest.NewServer
// (a real loopback TCP listener) created fresh per fuzz iteration, which
// under the native Go fuzzer's default per-core worker parallelism opens and
// tears down thousands of real sockets per second -- verified during this
// pass to drive host-wide TIME_WAIT accumulation into the tens of thousands
// on a machine already running many concurrent agent sessions, which had
// already caused a prior unrelated network-tooling outage this session. This
// RoundTripper-based approach performs the exact same request/response
// contract the AWS SDK's HTTP transport expects, with the exact same
// Content-Type and status/body scripting, but is fully synchronous, in-memory
// Go function calls -- zero kernel socket involvement, so no amount of fuzz
// parallelism can exhaust ephemeral ports or leave TIME_WAIT state behind.
type scriptedIAMRoundTripper struct {
	script []iamScriptedResponse
	hits   *int32
}

func (rt *scriptedIAMRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	n := atomic.AddInt32(rt.hits, 1)
	idx := int(n) - 1
	if idx >= len(rt.script) {
		idx = len(rt.script) - 1
	}
	resp := rt.script[idx]
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "text/xml")
	rec.WriteHeader(resp.status)
	_, _ = rec.Write(resp.body)
	result := rec.Result()
	result.Request = req
	return result, nil
}

// newFuzzIAMServer returns an iam.Client wired to an in-process
// scriptedIAMRoundTripper (see its doc comment for why this replaced a real
// httptest.Server) via the SDK's HTTPClient option, with BaseEndpoint set to
// a syntactically-valid but non-resolving URL (never actually dialed --
// RoundTrip is called directly, no DNS lookup or socket connect ever occurs).
// Retries are bounded and instant so fuzzing stays fast; static,
// non-functional credentials only (no real AWS auth occurs, no real network
// access of any kind occurs).
func newFuzzIAMServer(script []iamScriptedResponse) (*iam.Client, *int32) {
	hits := new(int32)
	cl := iam.New(iam.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("AKIAFUZZIAMCANARY0003", "fuzzSecretAccessKeyCanaryIAM0003fuzzKey", ""),
		BaseEndpoint: aws.String("https://iam.fuzz.invalid"),
		HTTPClient:   &http.Client{Transport: &scriptedIAMRoundTripper{script: script, hits: hits}},
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxAttempts = 2
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
		}),
	})
	return cl, hits
}

// iamFuzzRetryCeiling is a generous margin above MaxAttempts=2 configured
// above (mirrors the ceiling style in the sibling KMS/SM harness and
// keyorix's own internal/connect/awssm_response_fuzz_test.go).
const iamFuzzRetryCeiling = 6

// validListAccessKeysEmptyXML is a well-formed ListAccessKeys response with no
// existing keys -- used to hold the ListAccessKeys leg constant while fuzzing
// CreateAccessKey responses in isolation.
const validListAccessKeysEmptyXML = `<ListAccessKeysResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <ListAccessKeysResult>
    <AccessKeyMetadata/>
    <IsTruncated>false</IsTruncated>
  </ListAccessKeysResult>
  <ResponseMetadata><RequestId>fuzz-request-id</RequestId></ResponseMetadata>
</ListAccessKeysResponse>`

// validCreateAccessKeyXML is a well-formed, fully-populated CreateAccessKey
// response -- the positive control.
const validCreateAccessKeyXML = `<CreateAccessKeyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <CreateAccessKeyResult>
    <AccessKey>
      <UserName>fuzz-user</UserName>
      <AccessKeyId>AKIAFUZZVALIDKEY12345</AccessKeyId>
      <Status>Active</Status>
      <SecretAccessKey>validSecretAccessKeyMaterial1234567890ABCDEF</SecretAccessKey>
      <CreateDate>2026-01-01T00:00:00Z</CreateDate>
    </AccessKey>
  </CreateAccessKeyResult>
  <ResponseMetadata><RequestId>fuzz-request-id</RequestId></ResponseMetadata>
</CreateAccessKeyResponse>`

// validDeleteAccessKeyXML is a well-formed DeleteAccessKey response (empty
// result body -- real AWS returns no meaningful payload for this call).
const validDeleteAccessKeyXML = `<DeleteAccessKeyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <ResponseMetadata><RequestId>fuzz-request-id</RequestId></ResponseMetadata>
</DeleteAccessKeyResponse>`

// ---------------------------------------------------------------------------
// TestIAMRotation_PositiveControl_RoundTrips -- deterministic positive
// control: a fully valid List(empty)->Create->  (no deletes needed) sequence
// through the REAL mirrored GenerateUpstream logic must succeed and return
// the exact credential the fake server minted. Run first (and re-run at the
// end) to confirm the harness plumbing itself is sound before trusting any
// fuzz-derived negative result.
// ---------------------------------------------------------------------------
func TestIAMRotation_PositiveControl_RoundTrips(t *testing.T) {
	cl, _ := newFuzzIAMServer([]iamScriptedResponse{
		{status: 200, body: []byte(validListAccessKeysEmptyXML)},
		{status: 200, body: []byte(validCreateAccessKeyXML)},
	})

	out, err := mirrorGenerateUpstreamAWSIAM(context.Background(), cl, "fuzz-user")
	if err != nil {
		t.Fatalf("positive control: expected success, got error: %v", err)
	}
	var parsed map[string]string
	if jerr := json.Unmarshal([]byte(out), &parsed); jerr != nil {
		t.Fatalf("positive control: output not valid JSON: %v (%q)", jerr, out)
	}
	if parsed["access_key_id"] != "AKIAFUZZVALIDKEY12345" {
		t.Fatalf("positive control: got access_key_id %q, want AKIAFUZZVALIDKEY12345", parsed["access_key_id"])
	}
	if parsed["secret_access_key"] != "validSecretAccessKeyMaterial1234567890ABCDEF" {
		t.Fatalf("positive control: got secret_access_key %q, want the minted secret", parsed["secret_access_key"])
	}
	t.Logf("positive control OK: round-tripped %s", out)
}

// ---------------------------------------------------------------------------
// FuzzIAMCreateAccessKeyResponse -- mirrors the real call chain
// AWSIAMExecutor.GenerateUpstream's CreateAccessKey leg (awsiam.go:139-154)
// against a fuzzed CreateAccessKey response, with ListAccessKeys pinned to a
// valid empty-list response so the CreateAccessKey response is the only
// varying input.
//
// PRIMARY ORACLE (the finding under study): success (err == nil) must never
// be accompanied by an empty "access_key_id" or "secret_access_key" in the
// returned JSON.
// ---------------------------------------------------------------------------
func FuzzIAMCreateAccessKeyResponse(f *testing.F) {
	f.Add(200, []byte(validCreateAccessKeyXML))
	// NOTE: the three known-failing seed shapes (empty <AccessKeyId>, empty
	// <SecretAccessKey>, both empty) are deliberately NOT added here --
	// f.Add seeds replay as ordinary subtests under `go test ./...`, and this
	// finding is already recorded deterministically and safely by
	// TestIAMRotation_EmptyAccessKeyIdAcceptedAsSuccess_PoC and
	// TestIAMRotation_EmptySecretAccessKeyAcceptedAsSuccess_PoC below
	// (mirrors this campaign's standing convention -- see e.g. the sibling
	// KMS harness's FuzzKMSEncryptResponse). The fuzzer independently
	// rediscovers this class from the non-crashing seeds alone within its
	// first handful of executions.
	f.Add(200, []byte(`<CreateAccessKeyResponse><CreateAccessKeyResult></CreateAccessKeyResult></CreateAccessKeyResponse>`)) // no AccessKey element at all -- expect a caught nil, not a bypass
	f.Add(200, []byte(``))                                                                                                   // empty body -- io.EOF path, expect caught nil
	f.Add(400, []byte(`<ErrorResponse><Error><Code>LimitExceeded</Code><Message>too many keys</Message></Error><RequestId>r</RequestId></ErrorResponse>`))
	f.Add(403, []byte(`<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error><RequestId>r</RequestId></ErrorResponse>`))
	f.Add(500, []byte(``))
	f.Add(200, []byte(`not xml at all`))
	f.Add(200, []byte(`<CreateAccessKeyResponse><CreateAccessKeyResult><AccessKey><AccessKeyId>AKIA123</AccessKeyId>`)) // truncated mid-element
	f.Add(307, []byte(``))

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		code := clampHTTPStatusAWSIAM(status)
		cl, hits := newFuzzIAMServer([]iamScriptedResponse{
			{status: 200, body: []byte(validListAccessKeysEmptyXML)},
			{status: code, body: body},
		})

		var out string
		var err error
		guardPanicAWSIAM(t, "mirrorGenerateUpstreamAWSIAM (CreateAccessKey fuzz)", func() {
			out, err = mirrorGenerateUpstreamAWSIAM(context.Background(), cl, "fuzz-user")
		})

		// Oracle 1: fail-closed. Any CreateAccessKey status outside [200,300)
		// must not produce a reported success.
		if (code < 200 || code >= 300) && err == nil {
			t.Fatalf("BYPASS: CreateAccessKey status %d outside [200,300) treated as success, out=%q", code, out)
		}

		// Oracle 2 (THE FINDING): success must never carry an empty
		// access_key_id or secret_access_key.
		if err == nil {
			var parsed map[string]string
			if jerr := json.Unmarshal([]byte(out), &parsed); jerr != nil {
				t.Fatalf("success reported but output is not valid JSON: %v (%q)", jerr, out)
			}
			if parsed["access_key_id"] == "" {
				t.Fatalf("BYPASS: rotation reported success with an EMPTY access_key_id (awsiam.go:143's nil-check does not catch a present-but-empty <AccessKeyId> element) -- out=%q", out)
			}
			if parsed["secret_access_key"] == "" {
				t.Fatalf("BYPASS: rotation reported success with an EMPTY secret_access_key (awsiam.go:143's nil-check does not catch a present-but-empty <SecretAccessKey> element) -- out=%q", out)
			}
		}

		if h := atomic.LoadInt32(hits); h > iamFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake IAM server hit %d times for one rotation cycle", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorGenerateUpstreamAWSIAM (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// FuzzIAMListAccessKeysResponse -- mirrors the ListAccessKeys leg
// (awsiam.go:105-137: inventory existing keys, evict one if already at the
// two-key cap) against a fuzzed ListAccessKeys response, with CreateAccessKey
// and DeleteAccessKey pinned to valid responses.
//
// ORACLES:
//  1. No panic anywhere in list-parsing / eviction-selection, regardless of
//     how many keys, what their Status/CreateDate/AccessKeyId values are, or
//     whether required fields are missing.
//  2. mirrorEvictableAccessKey must only ever return an AccessKeyId that is
//     actually present (non-nil) in the metadata it was given, or "" -- it
//     must never fabricate or return a stale value.
//  3. The rotation cycle completes (or fails closed on a genuine transport
//     problem) without a bounded-retry or goroutine-leak violation.
//
// ---------------------------------------------------------------------------
func FuzzIAMListAccessKeysResponse(f *testing.F) {
	f.Add(200, []byte(validListAccessKeysEmptyXML))
	f.Add(200, []byte(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><UserName>u</UserName><AccessKeyId>AKIAOLD1</AccessKeyId><Status>Active</Status><CreateDate>2020-01-01T00:00:00Z</CreateDate></member><member><UserName>u</UserName><AccessKeyId>AKIAOLD2</AccessKeyId><Status>Inactive</Status><CreateDate>2021-01-01T00:00:00Z</CreateDate></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`))
	f.Add(200, []byte(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><AccessKeyId></AccessKeyId><Status>Active</Status></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`)) // empty AccessKeyId member
	f.Add(200, []byte(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><Status>Active</Status></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`))                            // missing AccessKeyId entirely
	f.Add(200, []byte(`<ListAccessKeysResponse><ListAccessKeysResult></ListAccessKeysResult></ListAccessKeysResponse>`))
	f.Add(200, []byte(``))
	f.Add(400, []byte(`<ErrorResponse><Error><Code>NoSuchEntity</Code><Message>no such user</Message></Error><RequestId>r</RequestId></ErrorResponse>`))
	f.Add(500, []byte(``))
	f.Add(200, []byte(`not xml`))
	f.Add(200, []byte(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><AccessKeyId>A</AccessKeyId>`)) // truncated

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		code := clampHTTPStatusAWSIAM(status)
		cl, hits := newFuzzIAMServer([]iamScriptedResponse{
			{status: code, body: body},
			{status: 200, body: []byte(validCreateAccessKeyXML)},
			{status: 200, body: []byte(validDeleteAccessKeyXML)},
		})

		var out string
		var err error
		guardPanicAWSIAM(t, "mirrorGenerateUpstreamAWSIAM (ListAccessKeys fuzz)", func() {
			out, err = mirrorGenerateUpstreamAWSIAM(context.Background(), cl, "fuzz-user")
		})

		// Oracle 1: fail-closed for a non-2xx ListAccessKeys status.
		if (code < 200 || code >= 300) && err == nil {
			t.Fatalf("BYPASS: ListAccessKeys status %d outside [200,300) treated as success, out=%q", code, out)
		}

		// Oracle 2: independently re-derive the eviction candidate from a
		// freshly-parsed ListAccessKeys call against the SAME fuzzed body,
		// and confirm mirrorEvictableAccessKey's pick (when it ran at all,
		// i.e. len(prior)>=2) is one of the actual non-nil AccessKeyIds seen.
		if code >= 200 && code < 300 {
			cl2, _ := newFuzzIAMServer([]iamScriptedResponse{{status: code, body: body}})
			listOut, lerr := cl2.ListAccessKeys(context.Background(), &iam.ListAccessKeysInput{UserName: aws.String("fuzz-user")})
			if lerr == nil && listOut != nil {
				present := map[string]bool{}
				nonNilCount := 0
				for _, k := range listOut.AccessKeyMetadata {
					if k.AccessKeyId != nil {
						present[*k.AccessKeyId] = true
						nonNilCount++
					}
				}
				if nonNilCount >= 2 {
					var victim string
					guardPanicAWSIAM(t, "mirrorEvictableAccessKey", func() {
						victim = mirrorEvictableAccessKey(listOut.AccessKeyMetadata)
					})
					if victim != "" && !present[victim] {
						t.Fatalf("INVARIANT VIOLATION: mirrorEvictableAccessKey returned %q, which is not among the parsed AccessKeyIds %v", victim, present)
					}
				}
			}
		}

		if h := atomic.LoadInt32(hits); h > iamFuzzRetryCeiling*2 { // two extra client calls in this target's oracle
			t.Fatalf("RETRY STORM: fake IAM server hit %d times for one rotation cycle", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorGenerateUpstreamAWSIAM (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// TestIAMRotation_EmptyAccessKeyIdAcceptedAsSuccess_PoC -- single-shot,
// deterministic demonstration (not fuzzed) of the finding: a 2xx
// CreateAccessKey response with a present-but-empty <AccessKeyId> is accepted
// as a successful rotation by awsiam.go's real check (mirrored verbatim in
// mirrorGenerateUpstreamAWSIAM above).
// ---------------------------------------------------------------------------
func TestIAMRotation_EmptyAccessKeyIdAcceptedAsSuccess_PoC(t *testing.T) {
	body := `<CreateAccessKeyResponse><CreateAccessKeyResult><AccessKey><AccessKeyId></AccessKeyId><SecretAccessKey>aRealLookingSecretValue1234567890</SecretAccessKey></AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>`
	cl, _ := newFuzzIAMServer([]iamScriptedResponse{
		{status: 200, body: []byte(validListAccessKeysEmptyXML)},
		{status: 200, body: []byte(body)},
	})

	out, err := mirrorGenerateUpstreamAWSIAM(context.Background(), cl, "fuzz-user")
	if err != nil {
		t.Fatalf("expected mirrorGenerateUpstreamAWSIAM to report success (demonstrating the gap), got error: %v", err)
	}
	var parsed map[string]string
	if jerr := json.Unmarshal([]byte(out), &parsed); jerr != nil {
		t.Fatalf("test setup bug: output not valid JSON: %v", jerr)
	}
	if parsed["access_key_id"] != "" {
		t.Fatalf("test setup bug: expected an empty access_key_id, got %q", parsed["access_key_id"])
	}
	t.Logf("CONFIRMED: rotation reported SUCCESS (err=nil) with access_key_id=%q secret_access_key=%q -- awsiam.go:143's nil-check (created.AccessKey.AccessKeyId == nil) does not catch a present-but-empty <AccessKeyId> XML element, because smithy-go's XML decoder returns a non-nil pointer to \"\" for it.", parsed["access_key_id"], parsed["secret_access_key"])
}

// ---------------------------------------------------------------------------
// TestIAMRotation_EmptySecretAccessKeyAcceptedAsSuccess_PoC -- the more
// operationally severe sibling: a valid-looking AccessKeyId paired with an
// empty SecretAccessKey. The caller has a plausible new access key ID with NO
// usable secret at all -- and, per awsiam.go:163-177, every PRIOR key would
// then be deleted too (since err == nil went past the check, deletion of
// priors proceeds), potentially leaving the account with a credential that
// looks rotated but cannot authenticate.
// ---------------------------------------------------------------------------
func TestIAMRotation_EmptySecretAccessKeyAcceptedAsSuccess_PoC(t *testing.T) {
	body := `<CreateAccessKeyResponse><CreateAccessKeyResult><AccessKey><AccessKeyId>AKIALOOKSVALID123456</AccessKeyId><SecretAccessKey></SecretAccessKey></AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>`
	cl, _ := newFuzzIAMServer([]iamScriptedResponse{
		{status: 200, body: []byte(validListAccessKeysEmptyXML)},
		{status: 200, body: []byte(body)},
	})

	out, err := mirrorGenerateUpstreamAWSIAM(context.Background(), cl, "fuzz-user")
	if err != nil {
		t.Fatalf("expected mirrorGenerateUpstreamAWSIAM to report success (demonstrating the gap), got error: %v", err)
	}
	var parsed map[string]string
	if jerr := json.Unmarshal([]byte(out), &parsed); jerr != nil {
		t.Fatalf("test setup bug: output not valid JSON: %v", jerr)
	}
	if parsed["access_key_id"] != "AKIALOOKSVALID123456" {
		t.Fatalf("test setup bug: expected the well-formed access_key_id to pass through, got %q", parsed["access_key_id"])
	}
	if parsed["secret_access_key"] != "" {
		t.Fatalf("test setup bug: expected an empty secret_access_key, got %q", parsed["secret_access_key"])
	}
	t.Logf("CONFIRMED: rotation reported SUCCESS with a plausible access_key_id=%q but an EMPTY secret_access_key -- the persisted credential (per awsiam.go's caller) would be unusable, and awsiam.go:163-177 would still proceed to delete every prior key since err==nil at that point.", parsed["access_key_id"])
}
