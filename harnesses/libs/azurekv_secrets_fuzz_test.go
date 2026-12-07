// azurekv_secrets_fuzz_test.go — response-parsing fuzz targets for
// github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets (data-plane
// secrets API), pinned to keyorix's exact go.mod versions (azcore v1.23.1,
// azsecrets v1.5.0), against keyorix commit 793fe8dbba8b50828065bc2feed0723935ad03b5
// (branch ci/govulncheck).
//
// # SCOPE
//
// Primary target (the assignment for this pass): internal/connect/azurekv.go's
// AzureKeyVaultConnector.GetSecret (azurekv.go:81-117), which calls
// azsecrets.Client.GetSecret — a DIFFERENT REST surface from azkeys'
// WrapKey/UnwrapKey (covered separately, see harnesses/libs branch
// libs-azurekv-empty-kek-fuzz, azurekv_fuzz_test.go, which ALSO already carries
// a narrower positive-control azsecrets GetSecret target,
// FuzzAzureSecretsGetSecretResponse, confirming only the already-fixed
// empty-value check). FuzzAzureKVConnectorGetSecretResponse below is a
// dedicated, deeper pass on the same call site: it additionally investigates
// the response's "id" field (confused-deputy potential) and Attributes
// (Enabled/Expires) — see that fuzz target's own doc comment for the honest
// verdict on both, reached BEFORE writing any assertion, not after.
//
// Secondary target, found during review of the SAME library: source_azure.go
// (internal/cli/secret/source_azure.go:74-90, azureClientAdapter.listNames),
// a sibling real keyorix call site that also uses azsecrets, walks
// NewListSecretPropertiesPager results, and calls the SDK's own
// `p.ID.Name()` on every non-nil ID. That method
// (azsecrets@v1.5.0/custom_client.go:57-60) unconditionally dereferences a
// *string that is nil whenever the id's URL path has fewer than two segments
// (security/keyvault/internal@v1.2.0/parse.go:16-35) — a genuine SDK-level nil-pointer
// panic, confirmed live below (FuzzAzureKVListSecretsMalformedID /
// TestAzureKVListSecretsMalformedID_NilPointerPanic_PoC), reachable from a
// misbehaving or compromised Key Vault-compatible endpoint. This is a
// different file:line than the primary target but the same library and the
// same "response-parsing panics on malformed data" question the assignment
// asked to check, so it is recorded here rather than discarded.
//
// WHY A MIRROR, NOT AN IMPORT: internal/connect and internal/cli/secret are
// both under keyorix's internal/ tree, which Go's internal-package visibility
// rule restricts to importers rooted at the keyorix module itself — this
// separate module cannot import them. The functions below are faithful,
// line-cited reproductions of the real logic as of the commit named above, so
// this harness exercises the ACTUAL calling-code behavior. Every reproduced
// function names its source file:line.
//
// SOCKET SAFETY: this file reuses the exact in-process (zero real sockets)
// azcore/policy.Transporter pattern already established in
// harnesses/libs/azurekv_fuzz_test.go (inProcessTransport, answering every
// request via httptest.NewRecorder() rather than a real listener) — that
// file's own doc comment records the TIME_WAIT-exhaustion incident this
// pattern exists to avoid. No real Azure credentials are used (fakeAzureCredential
// performs no I/O). -parallel=2, short -fuzztime bursts, per this campaign's
// standing constraints.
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

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// ---------------------------------------------------------------------------
// Shared plumbing (independent copy — this file must build and fuzz standalone
// even though harnesses/libs/azurekv_fuzz_test.go, on a different branch not
// present in this working tree, defines near-identical helpers under the same
// names; see each helper's own comment for why the duplication is deliberate
// rather than an oversight).
// ---------------------------------------------------------------------------

// secretsFuzzVaultURL is a fixed, fake https:// vault URL — never actually
// dialed, since secretsInProcessTransport intercepts every request before any
// real network I/O would occur. Scheme must be "https": Key Vault's bearer-token
// auth policy refuses to attach a token to a non-https request.
const secretsFuzzVaultURL = "https://fuzzvault.example.invalid"

// secretsFuzzRetryOptions disables azcore's default exponential-backoff
// retries (MaxRetries<0 means one try, no retries) — a 500/429/503 seed would
// otherwise cost real wall-clock seconds per fuzz iteration under the SDK's
// default 3-retry/backoff policy.
var secretsFuzzRetryOptions = policy.RetryOptions{MaxRetries: -1, RetryDelay: -1}

// secretsFuzzRetryCeiling bounds the fake server's hit count for a single
// logical call — a generous margin over the 1-2 requests (auth challenge +
// real request) each real call makes, not an exact-equality check.
const secretsFuzzRetryCeiling = 8

type fakeSecretsCredential struct{}

func (fakeSecretsCredential) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "fuzz-canary-token-not-a-real-credential"}, nil
}

// secretsInProcessTransport answers every request in-process via
// httptest.NewRecorder() — NEVER opens a real OS socket. An earlier pass in
// this campaign used a real httptest.NewTLSServer per fuzz iteration, which
// under go test -fuzz's worker parallelism exhausted the host's TIME_WAIT
// budget machine-wide; this pattern (established in azurekv_fuzz_test.go)
// avoids that entirely.
type secretsInProcessTransport struct {
	handler http.Handler
}

func (t secretsInProcessTransport) Do(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

// newSecretsFuzzTransport builds an in-process policy.Transporter that answers
// the SECOND request in Key Vault's own challenge/response auth flow with the
// given status/body — the first request of every call arrives with no
// Authorization header and is answered with a fake 401 challenge (mirroring
// the SDK's own internal FakeChallenge test helper, unreachable from this
// separate module via Go's internal-package rule, so its logic is reproduced
// here); only the follow-up, authorized request gets the fuzzed response.
func newSecretsFuzzTransport(code int, body []byte) (policy.Transporter, *int32) {
	var hits int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Bearer authorization="https://fake.local/tenant", resource="https://vault.azure.net"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write(body)
	})
	return secretsInProcessTransport{handler: handler}, &hits
}

func newSecretsFuzzOptions(transport policy.Transporter) *azsecrets.ClientOptions {
	return &azsecrets.ClientOptions{
		DisableChallengeResourceVerification: true,
		ClientOptions:                        azcore.ClientOptions{Transport: transport, Retry: secretsFuzzRetryOptions},
	}
}

// secretsClampHTTPStatus folds an arbitrary fuzzed int into [200,599],
// excluding 1xx (Go's net/http server treats WriteHeader(1xx) as an interim
// response, not a final one, so it cannot represent a genuine final status
// here anyway).
func secretsClampHTTPStatus(status int) int {
	if status >= 200 && status <= 599 {
		return status
	}
	if status < 0 {
		status = -status
	}
	return 200 + (status % 400)
}

// secretsGuardPanic runs fn and turns any panic into a t.Fatalf, so a genuine
// SDK or mirror-code panic is reported as a fuzz crash with full context
// rather than crashing the fuzz worker opaquely.
func secretsGuardPanic(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PANIC in %s: %v", label, r)
		}
	}()
	fn()
}

// ---------------------------------------------------------------------------
// mirrorConnectorGetSecret mirrors internal/connect/azurekv.go:81-117
// AzureKeyVaultConnector.GetSecret VERBATIM for the parts downstream of client
// construction. The ref-parsing / allowed_refs prefix checks (azurekv.go:82-98)
// are omitted deliberately: they run entirely on caller-supplied config and the
// ref string, never touch the HTTP response, and omitting them does not change
// what this harness is testing (response trust). name/version are passed
// straight through, exactly as the real code computes them from
// strings.Cut(ref, "/").
// ---------------------------------------------------------------------------
type mirrorConnectorSecretGetter interface {
	GetSecret(ctx context.Context, name, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
}

func mirrorConnectorGetSecret(ctx context.Context, cl mirrorConnectorSecretGetter, name, version, ref string) (string, azsecrets.GetSecretResponse, error) {
	out, err := cl.GetSecret(ctx, name, version, nil)
	if err != nil {
		return "", out, fmt.Errorf("azure-key-vault: get %q: %w", ref, err)
	}
	// azurekv.go:113-115 — the check this campaign's earlier sweep added (same
	// class as the AWS Secrets Manager SecretString=="" fix).
	if out.Value == nil || *out.Value == "" {
		return "", out, fmt.Errorf("azure-key-vault: secret %q has no value", ref)
	}
	return *out.Value, out, nil
}

// ---------------------------------------------------------------------------
// FuzzAzureKVConnectorGetSecretResponse — mirrors azurekv.go's GetSecret
// against a fuzzed azsecrets GetSecret response.
//
// Oracle 1 (fail-closed): the SDK requires EXACTLY status 200
// (runtime.HasStatusCode(httpResp, http.StatusOK), client.go:223 in
// azsecrets@v1.5.0) — any other status must error.
//
// Oracle 2 (regression guard, POSITIVE CONTROL — not expected to fire): an
// empty/missing value must never be returned as a successful fetch. Confirms
// azurekv.go:113-115's existing check is genuinely load-bearing under
// fuzzing, not merely correct by static reading.
//
// INVESTIGATED, NOT ASSERTED (per the review request to check "version/name
// confused-deputy" and Attributes gating — recorded honestly rather than
// turned into a vacuous check):
//   - The response's "id" field (echoing which vault/name/version the server
//     actually answered for) is NEVER read by azurekv.go — only out.Value is
//     read (azurekv.go:104-116). Unlike azkeys' WrapKey/UnwrapKey (where the
//     echoed key id gets PARSED and PINNED for later cryptographic operations,
//     making a name mismatch materially dangerous — see azurekv_fuzz_test.go's
//     mirrorEncrypt), a GetSecret value is consumed immediately and nothing
//     downstream re-derives trust from the echoed id. Because the HTTP request
//     itself already encodes the requested name/version in its URL path
//     (getSecretCreateRequest, client.go:232-251) and the vault endpoint is the
//     sole source of truth for what value comes back, adding an id-echo check
//     here would only re-verify a field the same untrusted response could
//     freely fabricate — it does not close any gap a malicious or compromised
//     endpoint (the one realistic adversary in this connector's own documented
//     threat model, see azurekv_fuzz_test.go's endpoint-validation comparison)
//     could not already exploit by simply setting Value directly. Confirmed:
//     no assertion added for this.
//   - Attributes.Enabled / Attributes.Expires / Attributes.NotBefore are never
//     read by azurekv.go either. Real Azure Key Vault enforces secret
//     enabled/validity-window gating SERVER-SIDE — GetSecret on a
//     disabled/not-yet-valid/expired secret returns an error status from the
//     real service, never a 200 with Attributes.Enabled=false — so this is the
//     server's job, not a client-side gap, for a genuine Key Vault endpoint.
//     For a non-genuine (malicious) endpoint the same reasoning as the id-echo
//     point applies: it already controls Value directly. No assertion added.
//
// ---------------------------------------------------------------------------
func FuzzAzureKVConnectorGetSecretResponse(f *testing.F) {
	f.Add(200, []byte(`{"value":"s3cr3t","id":"https://fuzzvault.vault.azure.net/secrets/fuzz-secret/abc123","attributes":{"enabled":true}}`))
	f.Add(200, []byte(`{}`))
	f.Add(200, []byte(`{"value":""}`))
	f.Add(200, []byte(`{"value":null}`))
	f.Add(200, []byte(`{"value":"s3cr3t","id":"https://fuzzvault.vault.azure.net/secrets/DIFFERENT-name/xyz789"}`)) // id names a different secret — see doc comment, not checked, not exploitable here
	f.Add(200, []byte(`{"value":"s3cr3t","attributes":{"enabled":false}}`))                                         // disabled per Attributes — see doc comment, not checked here, server's job
	f.Add(200, []byte(`{"value":"s3cr3t","attributes":{"expires":"2000-01-01T00:00:00Z"}}`))                        // expired per Attributes — same
	f.Add(400, []byte(`{"error":{"code":"BadParameter","message":"bad"}}`))
	f.Add(404, []byte(`{"error":{"code":"SecretNotFound","message":"not found"}}`))
	f.Add(500, []byte(``))
	f.Add(200, []byte(`not json`))
	f.Add(200, []byte(`{"value":"s3cr3t"`)) // truncated mid-object
	f.Add(307, []byte(``))
	f.Add(201, []byte(`{"value":"s3cr3t"}`)) // 201, not the exact 200 the SDK requires
	f.Add(200, []byte(`{"value":"s3cr3t","contentType":"application/octet-stream","managed":true,"tags":{"k":"v"}}`))

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		code := secretsClampHTTPStatus(status)
		transport, hits := newSecretsFuzzTransport(code, body)

		cl, err := azsecrets.NewClient(secretsFuzzVaultURL, fakeSecretsCredential{}, newSecretsFuzzOptions(transport))
		if err != nil {
			t.Fatalf("test setup: azsecrets.NewClient: %v", err)
		}

		var value string
		var resp azsecrets.GetSecretResponse
		secretsGuardPanic(t, "mirrorConnectorGetSecret", func() {
			value, resp, err = mirrorConnectorGetSecret(context.Background(), cl, "fuzz-secret", "", "fuzz-secret")
		})

		// Oracle 1: fail-closed.
		if code != http.StatusOK && err == nil {
			t.Fatalf("BYPASS: status %d treated as success, value=%q", code, value)
		}

		// Oracle 2: regression guard on the already-fixed empty-value bug.
		if code == http.StatusOK && err == nil && value == "" {
			t.Fatalf("BYPASS: azure-key-vault GetSecret returned success with an empty value (azurekv.go:113-115's existing check should have caught this)")
		}

		_ = resp // inspected only for the investigated-not-asserted points above

		if h := atomic.LoadInt32(hits); h > secretsFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake Key Vault server hit %d times for a single GetSecret call", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorConnectorGetSecret (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// mirrorListNames mirrors internal/cli/secret/source_azure.go:74-90
// azureClientAdapter.listNames VERBATIM.
// ---------------------------------------------------------------------------
func mirrorListNames(ctx context.Context, c *azsecrets.Client) ([]string, error) {
	pager := c.NewListSecretPropertiesPager(nil)
	var names []string
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.Value {
			if p == nil || p.ID == nil {
				continue
			}
			names = append(names, p.ID.Name()) // source_azure.go:86 — see THE FINDING below
		}
	}
	return names, nil
}

// fuzzListItem/fuzzListBody build a schema-conformant
// SecretPropertiesListResult body ({"value":[{"id": ...}, ...]}) with the
// "id" field's STRING CONTENT under fuzzer control, and deliberately no
// "nextLink" field at all — a fuzzed nextLink that happened to be non-empty
// would make the pager call NextPage again against the SAME fixed fake
// response forever (this handler never varies), hanging the fuzz worker.
// Omitting nextLink entirely (pager.More() checks page.NextLink != nil)
// guarantees the loop in mirrorListNames terminates after exactly one page,
// regardless of what other fuzzed content the body carries.
type fuzzListItem struct {
	ID *string `json:"id,omitempty"`
}
type fuzzListBody struct {
	Value []fuzzListItem `json:"value"`
}

func marshalFuzzListBody(t *testing.T, idPresent bool, idValue string) []byte {
	t.Helper()
	item := fuzzListItem{}
	if idPresent {
		item.ID = &idValue
	}
	b, err := json.Marshal(fuzzListBody{Value: []fuzzListItem{item}})
	if err != nil {
		t.Fatalf("test setup: json.Marshal: %v", err)
	}
	return b
}

// ---------------------------------------------------------------------------
// FuzzAzureKVListSecretsMalformedID — mirrors the real call chain
// fetchFromAzure -> collectAzure -> azureClientAdapter.listNames
// (source_azure.go:28-90), the CLI's `secret import azure` bulk-import path,
// against a fuzzed "id" string in a NewListSecretPropertiesPager page.
//
// THE FINDING: azsecrets@v1.5.0's (*ID).Name() (custom_client.go:57-60)
//
//	func (i *ID) Name() string {
//	    _, name, _ := internal.ParseID((*string)(i))
//	    return *name   // <-- unconditional dereference
//	}
//
// internal.ParseID (security/keyvault/internal@v1.2.0/parse.go:16-35) returns
// a NIL name pointer whenever the id string's URL path has fewer than two
// "/"-separated segments (e.g. "", a bare host with no path, or any string
// url.Parse treats as a single-segment relative path) — Name() then panics
// with a nil-pointer dereference. source_azure.go:83-86 guards only
// `p.ID == nil` (a nil *ID pointer), never the CONTENT of *p.ID, before
// calling .Name() — so a malformed "id" field in an otherwise well-formed 200
// NewListSecretPropertiesPager page crashes the CLI import command. This is a
// genuine SDK-level panic on attacker-influenced data (a misbehaving or
// compromised Key Vault-compatible endpoint at the operator-supplied
// --azure-vault-url), reachable through a real keyorix call site, though a
// DIFFERENT one from this pass's primary GetSecret target.
//
// Per this repo's "don't hardcode known-failing seeds" convention, no seed
// below reproduces the panic (each was hand-verified against parse.go's exact
// splitting logic before being added — see inline notes). The gap is recorded
// permanently via the deterministic, panic-recovering
// TestAzureKVListSecretsMalformedID_NilPointerPanic_PoC below instead, and a
// fresh, unseeded `go test -fuzz=FuzzAzureKVListSecretsMalformedID` run is
// expected to (and, per this pass's live run, does) rediscover it unaided.
// ---------------------------------------------------------------------------
func FuzzAzureKVListSecretsMalformedID(f *testing.F) {
	f.Add(true, "https://fuzzvault.vault.azure.net/secrets/fuzz-secret/abc123") // well-formed: 3 path segments, no panic
	f.Add(true, "https://fuzzvault.vault.azure.net/secrets/fuzz-secret")        // 2 segments (name, no version): Name() OK, Version() safely ""
	f.Add(true, "https://fuzzvault.vault.azure.net/secrets/")                   // trailing slash -> split=["secrets",""], len 2, Name()="" (non-nil), no panic
	f.Add(false, "")                                                            // id omitted entirely (p.ID==nil path) — always safe regardless of idValue text
	f.Add(true, "ftp://x/y/z")                                                  // scheme irrelevant to ParseID; 2 segments after the host, no panic
	f.Fuzz(func(t *testing.T, idPresent bool, idValue string) {
		body := marshalFuzzListBody(t, idPresent, idValue)
		transport, hits := newSecretsFuzzTransport(http.StatusOK, body)

		cl, err := azsecrets.NewClient(secretsFuzzVaultURL, fakeSecretsCredential{}, newSecretsFuzzOptions(transport))
		if err != nil {
			t.Fatalf("test setup: azsecrets.NewClient: %v", err)
		}

		secretsGuardPanic(t, "mirrorListNames", func() {
			_, _ = mirrorListNames(context.Background(), cl)
		})

		if h := atomic.LoadInt32(hits); h > secretsFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake Key Vault server hit %d times for a single list call", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorListNames (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// TestAzureKVListSecretsMalformedID_NilPointerPanic_PoC — single-shot,
// deterministic demonstration of the FuzzAzureKVListSecretsMalformedID
// finding, isolated from the fuzzer's random search and safely recovering the
// panic so `go test ./...` stays green.
// ---------------------------------------------------------------------------
func TestAzureKVListSecretsMalformedID_NilPointerPanic_PoC(t *testing.T) {
	idValue := "" // url.Parse("").Path == "" -> split has 1 element -> ParseID returns a nil name pointer
	body := marshalFuzzListBody(t, true, idValue)
	transport, _ := newSecretsFuzzTransport(http.StatusOK, body)

	cl, err := azsecrets.NewClient(secretsFuzzVaultURL, fakeSecretsCredential{}, newSecretsFuzzOptions(transport))
	if err != nil {
		t.Fatalf("test setup: azsecrets.NewClient: %v", err)
	}

	var panicked bool
	var panicVal any
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
				panicVal = r
			}
		}()
		_, _ = mirrorListNames(context.Background(), cl)
	}()

	if !panicked {
		t.Fatalf("expected a panic demonstrating the (*azsecrets.ID).Name() nil-pointer-dereference gap for id=%q, but mirrorListNames returned normally -- either this PoC's malformed id no longer reproduces it, or azsecrets@v1.5.0 fixed Name() upstream; re-verify before relying on this finding", idValue)
	}
	t.Logf("CONFIRMED: mirrorListNames (source_azure.go:74-90) panicked on a malformed \"id\" field (%q): %v -- azsecrets@v1.5.0's (*ID).Name() (custom_client.go:57-60) unconditionally dereferences the *string internal.ParseID returns, which is nil whenever the id's URL path has fewer than 2 segments (security/keyvault/internal@v1.2.0/parse.go:16-35). source_azure.go:83-86 only guards p.ID==nil, never the content of *p.ID, before calling .Name() -- a misbehaving or compromised Key Vault-compatible endpoint returning such an id would crash keyorix's `secret import azure` CLI command.", idValue, panicVal)
}
