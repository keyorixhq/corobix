// awssts_fuzz_test.go — response-parsing fuzz targets for aws-sdk-go-v2's STS
// service client's AssumeRole operation, pinned to keyorix's exact go.mod
// version (aws-sdk-go-v2 v1.47.0, service/sts v1.50.0).
//
// SCOPE AND TRUST MODEL (read this before the code below)
//
// Real keyorix call site (confirmed via grep, not guessed):
//   - internal/dynamic/awssts.go — the AWS STS dynamic-secret backend
//     (ADR-035, cloud-IAM): calls sts:AssumeRole to hand back short-lived AWS
//     credentials instead of minting a role on a database.
//
// THREAT MODEL — is this a genuine confused-deputy surface?
//
// STS AssumeRole is the textbook confused-deputy example in AWS's own docs,
// but that framing does NOT transfer directly to keyorix's usage. The role
// that actually gets assumed is determined SERVER-SIDE by real AWS, from (a)
// the calling principal's own IAM permissions (keyorix's ambient credential,
// resolved via the standard chain — env/instance-profile/IRSA) and (b) the
// RoleArn keyorix itself put in the request. A response body cannot cause a
// genuinely-honest AWS STS endpoint to grant credentials for a DIFFERENT role
// than the one requested — the request, not the response, is what determines
// which role gets assumed. So the classic "attacker rewrites the response to
// grant broader access" confused-deputy shape does not apply against the real
// AWS endpoint.
//
// It only becomes reachable if keyorix's STS calls go to a non-AWS,
// attacker-controlled endpoint. keyorix's OWN code
// (internal/dynamic/awssts.go) contains zero references to
// BaseEndpoint/AWS_ENDPOINT_URL/a config field for a custom STS endpoint —
//
//	grep -n "BaseEndpoint|EndpointResolver|AWS_ENDPOINT_URL|endpoint_url|WithBaseEndpoint" internal/dynamic/awssts.go
//	matches nothing.
//
// BUT awssts.go:85 builds its client via awsconfig.LoadDefaultConfig(ctx,
// opts...), and the AWS SDK's own config resolution unconditionally honors
// the AWS_ENDPOINT_URL env var (and the per-service AWS_ENDPOINT_URL_STS
// variant) unless AWS_IGNORE_CONFIGURED_ENDPOINT_URLS is explicitly set —
// which keyorix never sets (same mechanism this campaign's sibling AWS
// KMS/Secrets Manager pass traced in aws-sdk-go-v2/config@v1.33.4/
// env_config.go and resolve.go). So: an operator who can set an environment
// variable on the keyorix process (a normal deploy-time capability, and the
// standard way to point at a LocalStack-style STS-compatible endpoint in
// dev/test) CAN redirect STS traffic to an arbitrary endpoint with zero
// keyorix code change. This does NOT, on its own, make this a high-severity
// finding — setting an env var on the keyorix process is already a
// significant deployment-configuration privilege. It DOES mean the
// response-trust questions below are worth answering precisely, exactly as
// the KMS/SM sibling pass concluded for its own targets.
//
// ExternalId: awssts.go:124-126 sets ExternalId on the request whenever the
// operator configures one (awsSTSConfig.ExternalID, awssts.go:68). This is
// the standard AWS-recommended cross-account confused-deputy mitigation, used
// correctly as a REQUEST-side parameter — there is no way a RESPONSE could be
// misinterpreted with respect to ExternalId, because ExternalId is never
// echoed back in AssumeRoleOutput and awssts.go never tries to read one back.
//
// This harness uses the SDK's own client-level HTTPClient option (sts.Options
// field, NOT a keyorix config surface) to answer every AssumeRole call
// entirely in-process via httptest.NewRecorder — see inMemorySTSHTTPClient's
// doc comment below for why this harness uses an in-memory transport rather
// than a real httptest.Server (the sibling AWS KMS/SM pass's original
// mechanism): a real httptest.Server opens a genuine loopback TCP socket per
// instance, and this pass's first live fuzz run (10 parallel workers,
// ~20,000 executions in 120s, each opening/closing its own server) risked
// ephemeral-port exhaustion on the host. No real network call is made either
// way; no real AWS credentials are used (static, non-functional canary
// credentials only).
//
// STS uses the older AWS Query/XML protocol (aws/protocol/query), NOT the
// awsJson1.1 protocol KMS/Secrets Manager use — confirmed directly from the
// vendored SDK: sts@v1.50.0/api_client.go imports
// "github.com/aws/aws-sdk-go-v2/aws/protocol/query", and
// deserializers.go's awsAwsquery_deserializeOpAssumeRole expects an XML body
// whose root element contains an <AssumeRoleResult> child
// (deserializers.go:77 decoder.GetElement("AssumeRoleResult")). All fuzzed
// and hand-built response bodies in this file are XML, not JSON.
//
// WHY A MIRROR, NOT AN IMPORT: internal/dynamic is under keyorix's internal/
// tree, which Go's internal-package visibility rule restricts to importers
// rooted at the keyorix module itself — a separate module (this one) cannot
// import it at all, regardless of go.mod tricks. The functions below are
// faithful, line-cited reproductions of the real logic (as of keyorix commit
// 793fe8dbba8b50828065bc2feed0723935ad03b5, this pass's target commit) so
// this harness exercises the ACTUAL calling-code behavior, not a hypothetical
// stand-in. Every reproduced function names its source file:line so a
// reviewer can diff it directly against the real file. One function
// (mirrorComputeLeaseExpiresAt) mirrors internal/core/dynamic_secrets.go
// instead, since that is where the OTHER half of the Expiration-trust
// question actually lives — see that function's doc comment.
package libsfuzz

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// ---------------------------------------------------------------------------
// Mirrors of keyorix internal/dynamic/awssts.go
// ---------------------------------------------------------------------------

// mirrorStsMinDurationSeconds mirrors awssts.go:46 stsMinDurationSeconds.
const mirrorStsMinDurationSeconds int32 = 900

// mirrorStsRoleAssumer mirrors awssts.go:50-52 stsRoleAssumer.
type mirrorStsRoleAssumer interface {
	AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, optFns ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

// mirrorAwsSTSConfig mirrors awssts.go:65-75 awsSTSConfig (fields relevant to
// the AssumeRole call and response-handling; AllowedAccountID's own request-side
// validation is out of scope for this response-trust pass and omitted).
type mirrorAwsSTSConfig struct {
	RoleARN         string
	Region          string
	ExternalID      string
	DurationSeconds int32
}

// mirrorBuildAssumeRoleInput mirrors awssts.go:111-131 buildAssumeRoleInput
// VERBATIM (the Policy/creationTemplate branch is included for fidelity but
// not exercised by the fuzz targets below, which pass an empty template).
func mirrorBuildAssumeRoleInput(cfg mirrorAwsSTSConfig, sessionName, creationTemplate string, ttl time.Duration) *sts.AssumeRoleInput {
	duration := cfg.DurationSeconds
	if duration <= 0 {
		duration = int32(ttl.Seconds())
	}
	if duration < mirrorStsMinDurationSeconds {
		duration = mirrorStsMinDurationSeconds
	}
	in := &sts.AssumeRoleInput{
		RoleArn:         aws.String(cfg.RoleARN),
		RoleSessionName: aws.String(sessionName),
		DurationSeconds: aws.Int32(duration),
	}
	if cfg.ExternalID != "" {
		in.ExternalId = aws.String(cfg.ExternalID)
	}
	if tmpl := strings.TrimSpace(creationTemplate); tmpl != "" {
		in.Policy = aws.String(tmpl)
	}
	return in
}

// mirrorStsCredentialFields mirrors awssts.go:133-146 stsCredentialFields
// VERBATIM. NOTE the exact defect under study: every one of
// AccessKeyId/SecretAccessKey/SessionToken is unwrapped via aws.ToString with
// NO emptiness check — a nil pointer (field absent from the wire response)
// silently becomes "" in the returned field map, same as a genuinely-present
// empty string would.
func mirrorStsCredentialFields(cfg mirrorAwsSTSConfig, out *sts.AssumeRoleOutput) map[string]string {
	fields := map[string]string{
		"access_key_id":     aws.ToString(out.Credentials.AccessKeyId),
		"secret_access_key": aws.ToString(out.Credentials.SecretAccessKey),
		"session_token":     aws.ToString(out.Credentials.SessionToken),
	}
	if cfg.Region != "" {
		fields["region"] = cfg.Region
	}
	if out.Credentials.Expiration != nil {
		fields["expiration"] = out.Credentials.Expiration.UTC().Format(time.RFC3339)
	}
	return fields
}

// mirrorSTSIssue mirrors the response-handling core of awssts.go:151-178
// Issue (the JSON-config-unmarshal and random-session-suffix steps are
// omitted — irrelevant to response trust; cfg/sessionName are passed in
// directly instead). NOTE the exact defect under study: the ONLY validation
// applied to *sts.AssumeRoleOutput before treating the call as a success is
// `out.Credentials == nil` (awssts.go:174-176) — it does NOT check that
// AccessKeyId/SecretAccessKey/SessionToken are individually non-empty, and it
// never reads out.AssumedRoleUser at all.
func mirrorSTSIssue(ctx context.Context, client mirrorStsRoleAssumer, cfg mirrorAwsSTSConfig, sessionName, creationTemplate string, ttl time.Duration) (map[string]string, error) {
	out, err := client.AssumeRole(ctx, mirrorBuildAssumeRoleInput(cfg, sessionName, creationTemplate, ttl))
	if err != nil {
		return nil, fmt.Errorf("aws-sts: assume role: %w", err)
	}
	if out.Credentials == nil { // awssts.go:174-176 — the ONE check
		return nil, fmt.Errorf("aws-sts: assume role returned no credentials")
	}
	return mirrorStsCredentialFields(cfg, out), nil
}

// mirrorComputeLeaseExpiresAt mirrors internal/core/dynamic_secrets.go:588-593
// (as of the target commit) — the OTHER half of the Expiration-trust chain.
// After Issue() returns, the caller (IssueLease) computes the lease's
// ExpiresAt from the requested ttl, THEN OVERRIDES it with
// cred.Fields["expiration"] whenever the engine provided one, on the
// documented rationale that cloud-IAM engines floor the requested ttl up to
// their own provider minimum and the credential's true expiry can exceed what
// was asked for. NOTE the exact defect under study: this override trusts the
// parsed timestamp verbatim — there is no check that it is actually AFTER
// `now`, or even after the issue time. A response with a past or zero
// Expiration is trusted exactly like a legitimate future one.
func mirrorComputeLeaseExpiresAt(now time.Time, ttl time.Duration, fields map[string]string) time.Time {
	expiresAt := now.Add(ttl)
	if raw := fields["expiration"]; raw != "" {
		if actual, perr := time.Parse(time.RFC3339, raw); perr == nil {
			expiresAt = actual
		}
	}
	return expiresAt
}

// mirrorArnAccountID mirrors awssts.go:197-203 arnAccountID VERBATIM.
func mirrorArnAccountID(arnStr string) string {
	parts := strings.SplitN(arnStr, ":", 6)
	if len(parts) < 5 {
		return ""
	}
	return parts[4]
}

// ---------------------------------------------------------------------------
// Shared test plumbing
// ---------------------------------------------------------------------------

// clampHTTPStatus folds an arbitrary fuzzed int into [200,599], deliberately
// EXCLUDING the 1xx informational range — mirrors keyorix's own
// internal/connect/connect_fuzz_helpers_test.go:43-51 clampHTTPStatus, and
// this same campaign's AWS KMS/SM sibling pass's awssdk_fuzz_test.go
// clampHTTPStatus, for the identical documented reason (Go's net/http server
// treats WriteHeader(1xx) as interim, not final, so a naive clamp landing in
// 100-199 would compare against a status the client never actually receives).
func clampHTTPStatusSTS(status int) int {
	if status >= 200 && status <= 599 {
		return status
	}
	if status < 0 {
		status = -status
	}
	return 200 + (status % 400)
}

// guardPanicSTS runs fn and turns any panic into a t.Fatalf, so a genuine SDK
// or mirror-code panic is reported as a fuzz crash with full context.
func guardPanicSTS(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PANIC in %s: %v", label, r)
		}
	}()
	fn()
}

// stsFuzzRetryCeiling is a generous margin above MaxAttempts=2 configured
// below — a bound-check, not an exact-equality check, mirroring the ceiling
// style used across this campaign.
const stsFuzzRetryCeiling = 6

// inMemorySTSHTTPClient implements aws.HTTPClient (Do(*http.Request)
// (*http.Response, error), aws-sdk-go-v2@v1.47.0/aws/config.go:15-17) by
// answering every request in-process via httptest.NewRecorder, with NO real
// TCP socket opened anywhere.
//
// SAFETY NOTE (added after this pass's first live fuzz burst): the original
// version of this harness used httptest.NewServer (a real loopback TCP
// listener) created and torn down FRESH inside every single fuzz iteration.
// Go's native fuzzer runs GOMAXPROCS-many parallel workers by default (10 on
// this machine), so a 120s burst opened and closed on the order of ~20,000
// real sockets in that window — cumulative load from that kind of pattern
// across many concurrent agent sessions on this host has previously
// exhausted ephemeral ports and broken unrelated git/gh network operations
// machine-wide. This in-memory client removes the real socket entirely
// (option (a) from the fix: an http.RoundTripper/HTTPClient that calls the
// fake server's logic directly via httptest.NewRecorder), so fuzzing at any
// parallelism no longer touches the network stack at all. See this file's
// git history / the pass report for the one-time run that used the old,
// socket-based version, and its confirmed-clean netstat check afterward.
type inMemorySTSHTTPClient struct {
	code int
	body []byte
	hits *int32
}

func (c *inMemorySTSHTTPClient) Do(req *http.Request) (*http.Response, error) {
	atomic.AddInt32(c.hits, 1)
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "text/xml")
	rec.WriteHeader(c.code)
	_, _ = rec.Write(c.body)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// newFuzzSTSServer returns an sts.Client wired to answer every AssumeRole
// call with the given status/body entirely in-memory (see
// inMemorySTSHTTPClient's doc comment) — no real network I/O, no ports.
// Retries are bounded so fuzzing stays fast; static, non-functional
// credentials only (no real AWS auth ever occurs). The name and signature
// (minus the now-nonexistent *httptest.Server) are kept close to the
// original for readability against this file's history.
func newFuzzSTSServer(code int, body []byte) (*sts.Client, *int32) {
	var hits int32
	cl := sts.New(sts.Options{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider("AKIAFUZZSTSCANARY0003", "fuzzSecretAccessKeyCanarySTS0003fuzzKey", ""),
		HTTPClient:  &inMemorySTSHTTPClient{code: code, body: body, hits: &hits},
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxAttempts = 2
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
		}),
	})
	return cl, &hits
}

const mirrorRequestedRoleARN = "arn:aws:iam::123456789012:role/keyorix-dynamic"

// validSTSAssumeRoleXML builds a genuinely well-formed AssumeRole response
// body, matching the shape confirmed against sts@v1.50.0/deserializers.go's
// awsAwsquery_deserializeOpAssumeRole (root -> AssumeRoleResult ->
// Credentials/AssumedRoleUser/PackedPolicySize).
func validSTSAssumeRoleXML(accessKeyID, secretAccessKey, sessionToken, expiration, assumedRoleArn, assumedRoleID string) []byte {
	return []byte(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>` + accessKeyID + `</AccessKeyId>
      <SecretAccessKey>` + secretAccessKey + `</SecretAccessKey>
      <SessionToken>` + sessionToken + `</SessionToken>
      <Expiration>` + expiration + `</Expiration>
    </Credentials>
    <AssumedRoleUser>
      <Arn>` + assumedRoleArn + `</Arn>
      <AssumedRoleId>` + assumedRoleID + `</AssumedRoleId>
    </AssumedRoleUser>
    <PackedPolicySize>6</PackedPolicySize>
  </AssumeRoleResult>
  <ResponseMetadata>
    <RequestId>fuzz-request-id-0001</RequestId>
  </ResponseMetadata>
</AssumeRoleResponse>`)
}

// ---------------------------------------------------------------------------
// FuzzSTSAssumeRoleResponse — mirrors the real call chain
// AWSSTSEngine.Issue() -> stsRoleAssumer.AssumeRole() -> stsCredentialFields()
// (internal/dynamic/awssts.go:151-178) against a fuzzed STS AssumeRole
// response.
// ---------------------------------------------------------------------------
func FuzzSTSAssumeRoleResponse(f *testing.F) {
	f.Add(200, validSTSAssumeRoleXML("ASIAFUZZEXAMPLE", "secretFuzzExampleKeyMaterial1234567890AB", "FuzzSessionTokenExampleTokenTokenToken==", "2030-01-01T00:00:00Z", "arn:aws:sts::123456789012:assumed-role/keyorix-dynamic/keyorix-dyn-abc123", "AROAEXAMPLE:keyorix-dyn-abc123"))
	// NOTE: known-failing seeds (a present-but-empty <Credentials> element, and
	// an empty <AccessKeyId> alongside populated SecretAccessKey/SessionToken)
	// are deliberately NOT added here, mirroring this campaign's standing
	// convention (see e.g. the AWS KMS/SM sibling pass's
	// FuzzKMSEncryptResponse comment, and the pgx/xrv/i18n harnesses): go test
	// ./... replays every f.Add seed as an ordinary subtest, so a hardcoded
	// failing seed would permanently red the whole module's test suite for a
	// finding that's already pinned safely elsewhere. This exact bug is
	// recorded deterministically and safely by
	// TestSTSAssumeRole_EmptyCredentialFields_ReturnsSuccess_PoC below
	// instead. The fuzzer independently rediscovers this class from the
	// non-crashing seeds alone within its first handful of executions.
	f.Add(200, []byte(`<AssumeRoleResponse><AssumeRoleResult></AssumeRoleResult></AssumeRoleResponse>`))
	f.Add(200, []byte(``))
	f.Add(400, []byte(`<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`))
	f.Add(403, []byte(`<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`))
	f.Add(500, []byte(``))
	f.Add(200, []byte(`not xml at all`))
	f.Add(200, []byte(`<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>AKIA</AccessKeyId>`)) // truncated mid-element
	f.Add(307, []byte(``))
	f.Add(200, []byte(`<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>AKIA</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>1970-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`)) // past Expiration -- not asserted on by this fuzz target's oracles (see TestSTSAssumeRole_PastExpiration_TrustedAsActualExpiry_PoC for that), included only for deserializer-shape coverage

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		code := clampHTTPStatusSTS(status)
		cl, hits := newFuzzSTSServer(code, body)

		cfg := mirrorAwsSTSConfig{RoleARN: mirrorRequestedRoleARN, Region: "us-east-1"}

		var fields map[string]string
		var err error
		guardPanicSTS(t, "mirrorSTSIssue", func() {
			fields, err = mirrorSTSIssue(context.Background(), cl, cfg, "keyorix-dyn-fuzz", "", time.Hour)
		})

		// Oracle 1: fail-closed. Any status outside [200,300) must error.
		if (code < 200 || code >= 300) && err == nil {
			t.Fatalf("BYPASS: status %d outside [200,300) treated as success, fields=%v", code, fields)
		}

		// Oracle 2 (THE FINDING): a 2xx response whose Credentials element is
		// present (so out.Credentials != nil, passing awssts.go's ONE check)
		// but has an empty/missing AccessKeyId, SecretAccessKey, or
		// SessionToken must not be treated as a successful issuance. Mirrors
		// the already-confirmed-true awskms.go CiphertextBlob-emptiness class
		// from this campaign's AWS KMS/SM sibling pass, applied to STS's three
		// credential sub-fields.
		if err == nil {
			if fields["access_key_id"] == "" || fields["secret_access_key"] == "" || fields["session_token"] == "" {
				t.Fatalf("BYPASS: AssumeRole treated as success with an empty credential sub-field: %+v (awssts.go:174-176 only checks Credentials==nil, never the sub-fields)", fields)
			}
		}

		if h := atomic.LoadInt32(hits); h > stsFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake STS server hit %d times for a single AssumeRole call", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorSTSIssue (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// TestSTSAssumeRole_PositiveControl_ValidResponseRoundTrips — single-shot,
// deterministic confirmation that a genuinely well-formed AssumeRole response
// round-trips correctly through mirrorSTSIssue AND
// mirrorComputeLeaseExpiresAt, exercising the same shape the fuzz target and
// PoC tests below build on. Re-run at the end of this pass to confirm nothing
// regressed.
// ---------------------------------------------------------------------------
func TestSTSAssumeRole_PositiveControl_ValidResponseRoundTrips(t *testing.T) {
	future := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	body := validSTSAssumeRoleXML("ASIAFUZZEXAMPLE", "secretFuzzExampleKeyMaterial1234567890AB", "FuzzSessionTokenExampleTokenTokenToken==", future, "arn:aws:sts::123456789012:assumed-role/keyorix-dynamic/keyorix-dyn-abc123", "AROAEXAMPLE:keyorix-dyn-abc123")
	cl, hits := newFuzzSTSServer(200, body)

	cfg := mirrorAwsSTSConfig{RoleARN: mirrorRequestedRoleARN, Region: "eu-west-1"}
	fields, err := mirrorSTSIssue(context.Background(), cl, cfg, "keyorix-dyn-poc", "", time.Hour)
	if err != nil {
		t.Fatalf("expected success for a well-formed response, got: %v", err)
	}
	if fields["access_key_id"] != "ASIAFUZZEXAMPLE" || fields["secret_access_key"] == "" || fields["session_token"] == "" {
		t.Fatalf("positive control: expected populated credential fields, got %+v", fields)
	}
	if fields["region"] != "eu-west-1" {
		t.Fatalf("positive control: expected region to be threaded through, got %+v", fields)
	}
	expiresAt := mirrorComputeLeaseExpiresAt(time.Now(), time.Hour, fields)
	if !expiresAt.After(time.Now().Add(90 * time.Minute)) {
		t.Fatalf("positive control: expected the AWS-reported future Expiration to be trusted (~2h out), got %v", expiresAt)
	}
	if atomic.LoadInt32(hits) != 1 {
		t.Fatalf("positive control: expected exactly 1 request, got %d", atomic.LoadInt32(hits))
	}
	t.Logf("CONFIRMED: positive control round-trips cleanly — fields=%+v expiresAt=%v", fields, expiresAt)
}

// ---------------------------------------------------------------------------
// TestSTSAssumeRole_EmptyCredentialFields_ReturnsSuccess_PoC — single-shot,
// deterministic demonstration (not fuzzed; the shape is known from source
// reading, this proves it rather than searching for it) that
// AWSSTSEngine.Issue accepts a 2xx AssumeRole response whose Credentials
// element is present but structurally empty (no AccessKeyId/SecretAccessKey/
// SessionToken/Expiration children at all) as a SUCCESS, producing a
// Credential whose three secret fields are all "" — a lease keyorix would
// happily persist, mark active, and hand to a caller as a usable AWS
// credential.
//
// Root cause: awssts.go:174-176 checks only `out.Credentials == nil`; a
// present-but-empty <Credentials></Credentials> element makes out.Credentials
// a non-nil *types.Credentials whose own fields are all nil pointers, so the
// check passes. stsCredentialFields (awssts.go:135-137) then unwraps each nil
// pointer via aws.ToString into "", with no emptiness check anywhere in the
// call chain.
// ---------------------------------------------------------------------------
func TestSTSAssumeRole_EmptyCredentialFields_ReturnsSuccess_PoC(t *testing.T) {
	body := []byte(`<AssumeRoleResponse><AssumeRoleResult><Credentials></Credentials></AssumeRoleResult></AssumeRoleResponse>`)
	cl, _ := newFuzzSTSServer(200, body)

	cfg := mirrorAwsSTSConfig{RoleARN: mirrorRequestedRoleARN}
	fields, err := mirrorSTSIssue(context.Background(), cl, cfg, "keyorix-dyn-poc", "", time.Hour)
	if err != nil {
		t.Fatalf("expected mirrorSTSIssue to return success=nil-error (demonstrating the gap), got error: %v", err)
	}
	if fields["access_key_id"] != "" || fields["secret_access_key"] != "" || fields["session_token"] != "" {
		t.Fatalf("test setup bug: expected all-empty credential fields, got %+v", fields)
	}
	t.Logf("CONFIRMED: Issue returned (fields=%+v, err=nil) for a 2xx response with a present-but-empty <Credentials> element -- awssts.go's real Issue (awssts.go:174-176) has no emptiness check on the individual credential sub-fields, only a nil-Credentials check. This would be encrypted and persisted as an active dynamic-secret lease (internal/core/dynamic_secrets.go's IssueLease) with no functioning AWS credential inside it.", fields)
}

// ---------------------------------------------------------------------------
// TestSTSAssumeRole_AssumedRoleUserArnNotVerified_PoC — single-shot,
// deterministic demonstration that awssts.go never reads
// AssumeRoleOutput.AssumedRoleUser at all, so nothing in the real call chain
// would notice if a response's AssumedRoleUser.Arn names a role other than
// the one that was actually requested (mirrorRequestedRoleARN below).
//
// Concrete impact, scoped honestly, mirroring this campaign's KMS sibling
// pass's TestKMSDecrypt_KeyIdMismatchNotVerified_PoC: this is NOT
// independently exploitable over a trusted, honest AWS STS endpoint — real
// AWS only ever assumes the role named in the REQUEST (chosen by keyorix
// itself from its own config, not attacker-influenced) and returns THAT
// role's ARN in AssumedRoleUser, so a truthful endpoint can never produce this
// mismatch. It matters only in the operator-endpoint-override scenario this
// file's package doc comment documents (AWS_ENDPOINT_URL_STS pointed at a
// malicious or compromised STS-compatible endpoint) — at which point the
// endpoint already fully controls what credentials keyorix receives
// regardless of any ARN cross-check, so adding one would not by itself close
// that scenario. Recorded as a confirmed-true, LOW/INFORMATIONAL-severity
// finding (defense-in-depth gap, not a novel escalation path) given the
// env-var privilege required to reach it — same severity framing as the KMS
// sibling finding, for the same underlying reason.
// ---------------------------------------------------------------------------
func TestSTSAssumeRole_AssumedRoleUserArnNotVerified_PoC(t *testing.T) {
	respondingArn := "arn:aws:sts::999999999999:assumed-role/attacker-controlled-role/some-session"
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	body := validSTSAssumeRoleXML("ASIAFUZZEXAMPLE", "secretFuzzExampleKeyMaterial1234567890AB", "FuzzSessionTokenExampleTokenTokenToken==", future, respondingArn, "AROAEXAMPLE:attacker-session")
	cl, _ := newFuzzSTSServer(200, body)

	cfg := mirrorAwsSTSConfig{RoleARN: mirrorRequestedRoleARN}
	fields, err := mirrorSTSIssue(context.Background(), cl, cfg, "keyorix-dyn-poc", "", time.Hour)
	if err != nil {
		t.Fatalf("expected mirrorSTSIssue to succeed (demonstrating the gap), got error: %v", err)
	}
	if fields["access_key_id"] == "" {
		t.Fatalf("test setup bug: expected populated credential fields, got %+v", fields)
	}
	t.Logf("CONFIRMED: Issue succeeded with a response AssumedRoleUser.Arn (%q) that names a role entirely different from the requested RoleArn (%q), and awssts.go's real Issue has no code path that would have caught this -- it never reads out.AssumedRoleUser at all. See severity/reachability discussion in this test's doc comment.", respondingArn, mirrorRequestedRoleARN)
}

// ---------------------------------------------------------------------------
// TestSTSAssumeRole_PastExpiration_TrustedAsActualExpiry_PoC — single-shot,
// deterministic demonstration that internal/core/dynamic_secrets.go's
// Expiration-trust override (mirrored here as mirrorComputeLeaseExpiresAt,
// dynamic_secrets.go:588-593) has no sanity check that the AWS-reported
// Expiration is actually in the future.
//
// Concrete impact: a lease's ExpiresAt would be set to a time already in the
// past relative to issuance. internal/storage/store/local_dynamic.go's
// ListExpiredActiveLeases sweep (confirmed via source read: filters on
// ExpiresAt < cutoff AND status IN ('active','revoke_failed')) would pick
// this lease up as expired on its very next run and call Revoke() on it --
// which for aws-sts is a documented no-op (awssts.go:180-183, RevokeInvalidatesCredential
// always false), so the lease's status flips to "revoked" essentially
// immediately while the real AWS credential (whatever duration AWS actually
// granted -- unrelated to this bogus Expiration) remains live and usable for
// its real lifetime. This is a bookkeeping/audit-trail integrity gap (a
// lease that says "revoked at time X" while its underlying AWS credential is
// still functionally valid), not a privilege escalation -- reachable only via
// the same operator-endpoint-override precondition discussed above, since a
// truthful AWS STS endpoint always returns an Expiration consistent with the
// DurationSeconds it granted (never before "now").
// ---------------------------------------------------------------------------
func TestSTSAssumeRole_PastExpiration_TrustedAsActualExpiry_PoC(t *testing.T) {
	past := "1970-01-01T00:00:00Z"
	body := validSTSAssumeRoleXML("ASIAFUZZEXAMPLE", "secretFuzzExampleKeyMaterial1234567890AB", "FuzzSessionTokenExampleTokenTokenToken==", past, "arn:aws:sts::123456789012:assumed-role/keyorix-dynamic/keyorix-dyn-abc123", "AROAEXAMPLE:keyorix-dyn-abc123")
	cl, _ := newFuzzSTSServer(200, body)

	cfg := mirrorAwsSTSConfig{RoleARN: mirrorRequestedRoleARN}
	now := time.Now()
	fields, err := mirrorSTSIssue(context.Background(), cl, cfg, "keyorix-dyn-poc", "", time.Hour)
	if err != nil {
		t.Fatalf("expected mirrorSTSIssue to succeed (demonstrating the gap), got error: %v", err)
	}
	expiresAt := mirrorComputeLeaseExpiresAt(now, time.Hour, fields)
	if !expiresAt.Before(now) {
		t.Fatalf("test setup bug: expected a past ExpiresAt, got %v (now=%v)", expiresAt, now)
	}
	t.Logf("CONFIRMED: a requested-ttl=1h Issue call produced a lease ExpiresAt of %v (already %v in the past at issuance time %v) because internal/core/dynamic_secrets.go's Expiration-override (dynamic_secrets.go:588-593) trusts the AWS-reported Expiration verbatim with no sanity check that it is after `now`. See severity/reachability discussion in this test's doc comment.", expiresAt, now.Sub(expiresAt), now)
}

// ---------------------------------------------------------------------------
// TestSTSArnAccountID_Table — plain table test for mirrorArnAccountID
// (awssts.go:197-203 arnAccountID), confirming the mirror matches the real
// function's documented behavior on well-formed and malformed ARNs. Not a
// fuzz target: this parser is pure string-splitting over an operator-supplied
// config value (role_arn), not attacker-controlled wire input, so it is out
// of this pass's response-trust scope -- included only so the mirror itself
// is independently verified correct before being relied on elsewhere in this
// file (it is not used by any oracle above; DYN-003 account-pinning is a
// request-side check, not a response-trust one).
// ---------------------------------------------------------------------------
func TestSTSArnAccountID_Table(t *testing.T) {
	cases := []struct{ arn, want string }{
		{"arn:aws:iam::123456789012:role/keyorix-dynamic", "123456789012"},
		{"arn:aws:sts::999999999999:assumed-role/x/y", "999999999999"},
		{"not-an-arn", ""},
		{"arn:aws:iam", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := mirrorArnAccountID(c.arn); got != c.want {
			t.Errorf("mirrorArnAccountID(%q) = %q, want %q", c.arn, got, c.want)
		}
	}
}
