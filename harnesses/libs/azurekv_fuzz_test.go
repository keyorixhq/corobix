// azurekv_fuzz_test.go — response-parsing fuzz targets for the Azure Key Vault
// SDK (azkeys + azsecrets), pinned to keyorix's exact go.mod versions
// (azcore v1.23.1, azidentity v1.14.1, azkeys v1.5.0, azsecrets v1.5.0).
//
// SCOPE AND TRUST MODEL (read this before the code below)
//
// Real keyorix call sites (confirmed via grep, not guessed):
//   - internal/crypto/azurekms/azurekms.go  (azkeys WrapKey/UnwrapKey — envelope
//     KEK wrapping, ADR-041, version-pinning + MAC binding added on top)
//   - internal/connect/azurekv.go           (azsecrets GetSecret — read-through
//     connector)
//   - internal/cli/secret/source_azure.go   (azsecrets NewListSecretPropertiesPager
//   - GetSecret — CLI bulk import)
//
// Endpoint-override determination (the crux question this pass was asked to
// investigate honestly): UNLIKE the AWS SDK (BaseEndpoint / AWS_ENDPOINT_URL
// env var, resolved deep inside config.LoadDefaultConfig), the Azure Key Vault
// SDK has no separate "endpoint override" mechanism at all -- azkeys.NewClient
// and azsecrets.NewClient both take the vault base URL as their FIRST,
// mandatory constructor argument (custom_client.go:27 in both packages: `func
// NewClient(vaultURL string, credential azcore.TokenCredential, options
// *ClientOptions) (*Client, error)`). There is no env-var-driven override to
// trace, because the "endpoint" and the "resource being addressed" are the
// same value keyorix already treats as security-relevant config. So the real
// question is how carefully keyorix validates THAT value before handing it to
// NewClient, and the three call sites differ substantially:
//
//   - azurekms.go (KMS/key-wrap path): validateKeyVaultHost (azurekms.go:152-167)
//     requires https and restricts the host to a fixed allow-list of real Azure
//     Key Vault / Managed HSM domain suffixes across every sovereign cloud
//     (.vault.azure.net, .vault.azure.cn, .vault.usgovcloudapi.net,
//     .vault.microsoftazure.de, .managedhsm.*) -- an operator-supplied
//     kms_key_id cannot point this client at an arbitrary HTTPS host at all.
//     azureKMSTransport (azurekms.go:182-189) then re-validates on every
//     connection via netutil.Dialer against IsPrivateOrLinkLocal, closing the
//     DNS-rebinding gap a one-time host-string check alone would leave open.
//     This is the tightest of the three -- a compromised DNS answer or config
//     typo cannot redirect KMS traffic to an attacker-controlled host.
//   - azurekv.go (secrets connector): validateConnectorAddressNotLinkLocal
//     (hardened_client.go:307-320) only rejects a LITERAL link-local IP
//     address (169.254.169.254 and friends) -- by design (its own doc comment:
//     "Vault connectors are admin-configured and commonly point at
//     on-prem/private-network instances by design"). It does NOT restrict the
//     host to any Azure domain suffix. So an admin-configured vaultURL CAN
//     point at an arbitrary public HTTPS host (anything that isn't a literal
//     link-local IP), and keyorix's live Azure bearer token would be sent
//     there. DNS-rebinding is still closed at dial time by
//     connectGuardedDialer inside newConnectHardenedTransport. This is a
//     documented, considered design choice (connectors are admin config, not
//     attacker input) rather than an oversight -- but it is a real difference
//     from azurekms.go's much tighter allow-list, worth recording precisely
//     rather than assuming both call sites behave the same way.
//   - source_azure.go (CLI import): zero host validation of any kind --
//     azureVaultURL comes straight from an operator-supplied --azure-vault-url
//     CLI flag into azsecrets.NewClient(azureVaultURL, cred, nil) with no
//     custom transport, no link-local check, no domain-suffix check. This is
//     an interactively-invoked, single-operator CLI tool (the operator already
//     holds their own Azure credentials and typed the URL themselves), a much
//     lower trust boundary than a server-side, config-driven connector or a
//     KMS backend serving concurrent tenants -- consistent with, not a
//     departure from, how the sibling AWS CLI import path was found to behave
//     in this same campaign.
//
// This harness points each real SDK client at a fixed, never-dialed
// https:// URL (fuzzVaultURL) and supplies a custom azcore/policy.Transporter
// (inProcessTransport, see below) that answers every request in-process via
// httptest.NewRecorder() -- no BaseEndpoint trick needed (the vaultURL
// argument already IS the endpoint) and, deliberately, NO REAL SOCKET OF ANY
// KIND is ever opened: an earlier version of this file used a real
// httptest.NewTLSServer per fuzz iteration, which under go test -fuzz's
// worker parallelism opened and closed thousands of real TCP listeners per
// second and measurably degraded the host's ephemeral-port/TIME_WAIT budget
// (see inProcessTransport's own doc comment for the full incident note). No
// real Azure credentials are used either (a local azcore.TokenCredential stub
// returns a static, non-functional token with no I/O of any kind -- see
// fakeAzureCredential below).
//
// WHY A MIRROR, NOT AN IMPORT: internal/crypto/azurekms and internal/connect
// are both under keyorix's internal/ tree, which Go's internal-package
// visibility rule restricts to importers rooted at the keyorix module itself
// -- a separate module (this one) cannot import them at all, regardless of
// go.mod tricks. The functions below are faithful, line-cited reproductions
// of the real logic (as of keyorix commit 793fe8dbba8b50828065bc2feed0723935ad03b5,
// this pass's target commit) so this harness exercises the ACTUAL
// calling-code behavior, not a hypothetical stand-in. Every reproduced
// function names its source file:line so a reviewer can diff it directly
// against the real file.
package libsfuzz

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// ---------------------------------------------------------------------------
// fakeAzureCredential — local azcore.TokenCredential stub. GetToken performs
// NO I/O and returns a static, non-functional bearer token; azkeys/azsecrets
// clients attach it as an Authorization header but this harness's fake server
// never checks it. This satisfies the "no real Azure credentials, no real
// network calls" constraint without depending on azidentity's environment/
// IMDS-probing DefaultAzureCredential at all.
// ---------------------------------------------------------------------------
type fakeAzureCredential struct{}

func (fakeAzureCredential) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "fuzz-canary-token-not-a-real-credential"}, nil
}

// ---------------------------------------------------------------------------
// Mirrors of keyorix internal/crypto/azurekms/azurekms.go. See package doc
// comment above for why these are reproductions, not imports.
// ---------------------------------------------------------------------------

// mirrorWrapAlgorithm mirrors azurekms.go:50.
var mirrorWrapAlgorithm = azkeys.EncryptionAlgorithmRSAOAEP256

// mirrorEnvelopeMagic mirrors azurekms.go:56.
const mirrorEnvelopeMagic = "keyorix-azkms-v1:"

// mirrorEnvelope mirrors azurekms.go:77-81 envelope VERBATIM.
type mirrorEnvelope struct {
	Version    string `json:"version"`
	Ciphertext []byte `json:"ciphertext"`
	MAC        []byte `json:"mac,omitempty"`
}

// mirrorVersionMAC mirrors azurekms.go:85-89 versionMAC VERBATIM.
func mirrorVersionMAC(plaintext []byte, version string) []byte {
	h := hmac.New(sha256.New, plaintext)
	h.Write([]byte(version))
	return h.Sum(nil)
}

// mirrorEncodeEnvelope mirrors azurekms.go:93-99 encodeEnvelope VERBATIM.
func mirrorEncodeEnvelope(version string, ciphertext, plaintext []byte) ([]byte, error) {
	body, err := json.Marshal(mirrorEnvelope{Version: version, Ciphertext: ciphertext, MAC: mirrorVersionMAC(plaintext, version)})
	if err != nil {
		return nil, fmt.Errorf("azure-kms: encode envelope: %w", err)
	}
	return append([]byte(mirrorEnvelopeMagic), body...), nil
}

// mirrorDecodeEnvelope mirrors azurekms.go:105-113 decodeEnvelope VERBATIM.
func mirrorDecodeEnvelope(blob []byte) (env mirrorEnvelope, ok bool, err error) {
	if !bytes.HasPrefix(blob, []byte(mirrorEnvelopeMagic)) {
		return mirrorEnvelope{}, false, nil
	}
	if err := json.Unmarshal(blob[len(mirrorEnvelopeMagic):], &env); err != nil {
		return mirrorEnvelope{}, false, fmt.Errorf("azure-kms: corrupt version-pinned envelope: %w", err)
	}
	return env, true, nil
}

// mirrorAzureKeysAPI mirrors azurekms.go:119-122 azureKeysAPI VERBATIM.
type mirrorAzureKeysAPI interface {
	WrapKey(ctx context.Context, name string, version string, parameters azkeys.KeyOperationParameters, options *azkeys.WrapKeyOptions) (azkeys.WrapKeyResponse, error)
	UnwrapKey(ctx context.Context, name string, version string, parameters azkeys.KeyOperationParameters, options *azkeys.UnwrapKeyOptions) (azkeys.UnwrapKeyResponse, error)
}

// mirrorAzureKMSClient mirrors azurekms.go:124-128 client.
type mirrorAzureKMSClient struct {
	keys       mirrorAzureKeysAPI
	keyName    string
	keyVersion string
}

// mirrorKEKSizeAZKV mirrors internal/crypto.KEKSize (32 bytes; AES-256 KEK).
const mirrorKEKSizeAZKV = 32

// mirrorValidateKEKAZKV mirrors internal/crypto/keyprovider.go:35-47 validateKEK
// VERBATIM. This is the ONE real downstream defense between an Azure KMS
// UnwrapKey response and the KEK keyorix actually uses for every other
// secret: internal/crypto/kms_provider.go:73-77 calls
// p.client.Decrypt(...) then unconditionally validateKEK(kek, p.name) — this
// is provider-agnostic and applies identically to the Azure client mirrored
// here, exactly as it does for the sibling AWS KMS pass.
func mirrorValidateKEKAZKV(key []byte, providerName string) ([]byte, error) {
	if len(key) != mirrorKEKSizeAZKV {
		return nil, fmt.Errorf("%s key provider: KEK must be %d bytes, got %d", providerName, mirrorKEKSizeAZKV, len(key))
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

// mirrorParseKeyID mirrors azurekms.go:220-238 parseKeyID VERBATIM (used here
// only for the KID-echo check inside mirrorEncrypt, exactly as the real code
// uses it).
func mirrorParseKeyID(keyID string) (vaultURL, name, version string, err error) {
	u, err := url.Parse(keyID)
	if err != nil {
		return "", "", "", fmt.Errorf("azure-kms: invalid kms_key_id %q: %w", keyID, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", "", "", fmt.Errorf("azure-kms: kms_key_id must be a key identifier URL (https://{vault}.vault.azure.net/keys/{name}[/{version}]), got %q", keyID)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "keys" || parts[1] == "" {
		return "", "", "", fmt.Errorf("azure-kms: kms_key_id path must be /keys/{name}[/{version}], got %q", u.Path)
	}
	vaultURL = u.Scheme + "://" + u.Host
	name = parts[1]
	if len(parts) >= 3 {
		version = parts[2]
	}
	return vaultURL, name, version, nil
}

// mirrorEncrypt mirrors azurekms.go:240-279 client.Encrypt VERBATIM. NOTE the
// exact defect under study: res.Result is returned/encoded completely
// unchecked for emptiness -- only res.KID (key-name match) is validated. A 2xx
// WrapKey response with a missing/empty "value" field produces a
// well-formed-looking, MAC-valid envelope wrapping ZERO bytes of ciphertext.
func (c *mirrorAzureKMSClient) mirrorEncrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	res, err := c.keys.WrapKey(ctx, c.keyName, c.keyVersion, azkeys.KeyOperationParameters{
		Algorithm: to.Ptr(mirrorWrapAlgorithm),
		Value:     plaintext,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("azure-kms: wrap key: %w", err)
	}
	var version string
	if res.KID != nil {
		_, kidName, kidVersion, perr := mirrorParseKeyID(string(*res.KID))
		if perr != nil {
			return nil, fmt.Errorf("azure-kms: wrap response KID %q is not a valid key identifier: %w", string(*res.KID), perr)
		}
		if kidName != c.keyName {
			return nil, fmt.Errorf("azure-kms: wrap response KID names key %q, configured key is %q — refusing to pin a version for a different key", kidName, c.keyName)
		}
		version = kidVersion
	}
	if version == "" {
		// azurekms.go:273-277 — fail-safe fallback to the legacy, unpinned blob.
		return res.Result, nil // azurekms.go:276 — unchecked, see finding below
	}
	return mirrorEncodeEnvelope(version, res.Result, plaintext) // azurekms.go:278 — res.Result unchecked, see finding below
}

// mirrorDecrypt mirrors azurekms.go:281-308 client.Decrypt VERBATIM. NOTE the
// exact defect under study: res.Result is returned completely unchecked for
// emptiness. The MAC check (when present) binds Version to res.Result and so
// INCIDENTALLY catches a wrong/empty res.Result in the pinned+MAC-present
// case -- but does nothing for legacy (non-pinned) blobs or pre-MAC pinned
// envelopes, where env.MAC is absent and the check is skipped entirely
// (azurekms.go:299-301's own comment: "only enforce the check when a MAC is
// actually present").
func (c *mirrorAzureKMSClient) mirrorDecrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	version := c.keyVersion
	wrapped := ciphertext
	env, pinned, err := mirrorDecodeEnvelope(ciphertext)
	if err != nil {
		return nil, err
	}
	if pinned {
		version = env.Version
		wrapped = env.Ciphertext
	}
	res, err := c.keys.UnwrapKey(ctx, c.keyName, version, azkeys.KeyOperationParameters{
		Algorithm: to.Ptr(mirrorWrapAlgorithm),
		Value:     wrapped,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("azure-kms: unwrap key: %w", err)
	}
	if pinned && len(env.MAC) > 0 {
		if !hmac.Equal(mirrorVersionMAC(res.Result, env.Version), env.MAC) {
			return nil, fmt.Errorf("azure-kms: version-pinned envelope failed integrity check: Version does not match the recovered key material — the envelope may have been tampered with")
		}
	}
	return res.Result, nil // azurekms.go:307 — unchecked outside the pinned+MAC-present case, see finding below
}

// ---------------------------------------------------------------------------
// Mirror of keyorix internal/connect/azurekv.go GetSecret. This one is
// included as a POSITIVE CONTROL / regression guard: the real code ALREADY
// checks for an empty secret value (azurekv.go:108-115, added as part of this
// same campaign's earlier awssm.go SecretString=="" fix), so this mirror's
// oracle is expected to hold under fuzzing, not to find a new bug.
// ---------------------------------------------------------------------------
type mirrorAzSecretGetter interface {
	GetSecret(ctx context.Context, name, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
}

// mirrorConnectorGetSecretAZKV mirrors azurekv.go:81-117 AzureKeyVaultConnector.GetSecret
// VERBATIM for the parts downstream of client construction (the ref-parsing /
// allowed_refs prefix checks are omitted — out of scope, this pass is about
// response trust, not access-control policy, and omitting them doesn't change
// what happens to the client's response).
func mirrorConnectorGetSecretAZKV(ctx context.Context, cl mirrorAzSecretGetter, name, version string) (string, error) {
	out, err := cl.GetSecret(ctx, name, version, nil)
	if err != nil {
		return "", fmt.Errorf("azure-key-vault: get %q: %w", name, err)
	}
	if out.Value == nil || *out.Value == "" {
		return "", fmt.Errorf("azure-key-vault: secret %q has no value", name)
	}
	return *out.Value, nil
}

// ---------------------------------------------------------------------------
// Shared test plumbing
// ---------------------------------------------------------------------------

// clampHTTPStatusAZKV folds an arbitrary fuzzed int into [200,599], excluding the
// 1xx range for the same reason keyorix's own connect_fuzz_helpers_test.go and
// this campaign's AWS pass (awssdk_fuzz_test.go) already do: Go's net/http
// server treats WriteHeader(1xx) as an interim response, not a final one.
func clampHTTPStatusAZKV(status int) int {
	if status >= 200 && status <= 599 {
		return status
	}
	if status < 0 {
		status = -status
	}
	return 200 + (status % 400)
}

// guardPanicAZKV runs fn and turns any panic into a t.Fatalf, so a genuine SDK or
// mirror-code panic is reported as a fuzz crash with full context rather than
// crashing the fuzz worker opaquely.
func guardPanicAZKV(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PANIC in %s: %v", label, r)
		}
	}()
	fn()
}

// azureFuzzRetryCeiling bounds the fake server's hit count for a single call.
// The Key Vault SDKs configured with default options (no explicit Retryer
// override here, unlike the AWS pass) still only retry on specific transient
// conditions (429/5xx with Retry-After semantics) — this ceiling is a
// generous margin, not an exact-equality check.
const azureFuzzRetryCeiling = 8

// IMPORTANT (added after an in-session incident on the host running this
// pass): an earlier version of this harness used httptest.NewTLSServer here
// — a REAL TCP listener opened fresh on every single fuzz iteration (each
// call to this function), closed again via defer at the end of that same
// iteration. Under go test -fuzz's default parallelism (10 workers on this
// machine) that is thousands of fresh listen/accept/close cycles per second,
// which piles up TIME_WAIT sockets on loopback fast enough to degrade
// unrelated network tools on the whole host (observed: netstat TIME_WAIT
// count in the tens of thousands after two 90s runs plus other concurrent
// agent activity). Fixed by replacing the real TLS server with
// inProcessTransport below, which never opens a socket at all — it invokes
// the fake Key Vault handler directly via httptest.NewRecorder(). This also
// sidesteps the earlier TLS-certificate-trust plumbing entirely, since no
// real handshake ever happens.
type inProcessTransport struct {
	handler http.Handler
}

func (t inProcessTransport) Do(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

// newFuzzKeyVaultTransport builds an in-process (zero real sockets)
// policy.Transporter that always answers the SECOND request in Key Vault's
// own challenge/response auth flow with the given status/body. The first
// request of every call arrives with no Authorization header — this mimics
// the SDK's own testing helper for exactly this purpose
// (github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/internal's
// FakeChallenge, which this harness's separate module cannot import — Go's
// internal-package visibility rule — so its exact logic is reproduced here
// instead) and is answered with a fake 401 challenge; only the follow-up,
// authorized request gets the fuzzed response.
func newFuzzKeyVaultTransport(code int, body []byte) (policy.Transporter, *int32) {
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
	return inProcessTransport{handler: handler}, &hits
}

// fuzzVaultURL is a fixed, fake https:// vault URL — never actually dialed,
// since inProcessTransport intercepts every request before any real network
// I/O would occur. Its scheme still needs to be "https" because Key Vault's
// bearer-token auth policy refuses to attach a token to a non-https request
// (a string check on the request URL, independent of whether a real TLS
// handshake ever happens).
const fuzzVaultURL = "https://fuzzvault.example.invalid"

// fuzzRetryOptions disables azcore's default exponential-backoff retries
// (MaxRetries<0 means one try, no retries; RetryDelay<0 means no delay even
// on the one retry path that remains) — a 500/429/503 seed would otherwise
// cost real wall-clock seconds per fuzz iteration (observed: ~10s for a
// single 500-status seed under the SDK's default 3-retry/800ms-backoff
// policy), the same reasoning as this campaign's AWS pass's zero-backoff
// retry.NewStandard override.
var fuzzRetryOptions = policy.RetryOptions{MaxRetries: -1, RetryDelay: -1}

// newFuzzKeysOptions builds azkeys.ClientOptions wired to transport and to
// skip the public-cloud challenge-resource-domain check (see
// newFuzzKeyVaultTransport's doc comment).
func newFuzzKeysOptions(transport policy.Transporter) *azkeys.ClientOptions {
	return &azkeys.ClientOptions{
		DisableChallengeResourceVerification: true,
		ClientOptions:                        azcore.ClientOptions{Transport: transport, Retry: fuzzRetryOptions},
	}
}

// newFuzzSecretsOptions is the azsecrets analogue of newFuzzKeysOptions.
func newFuzzSecretsOptions(transport policy.Transporter) *azsecrets.ClientOptions {
	return &azsecrets.ClientOptions{
		DisableChallengeResourceVerification: true,
		ClientOptions:                        azcore.ClientOptions{Transport: transport, Retry: fuzzRetryOptions},
	}
}

// ---------------------------------------------------------------------------
// FuzzAzureKeysWrapKeyResponse — mirrors the real call chain
// azurekms.client.Encrypt() against a fuzzed WrapKey response.
// ---------------------------------------------------------------------------
func FuzzAzureKeysWrapKeyResponse(f *testing.F) {
	f.Add(200, []byte(`{"value":"d3JhcHBlZC1rZXktbWF0ZXJpYWwtYnl0ZXMh","kid":"https://fuzzvault.vault.azure.net/keys/requested-key/abc123"}`))
	// The empty/null "value" cases (the known gap this target exists to find)
	// are deliberately NOT seeded here: a seed that reproducibly fails would
	// leave `go test ./...` permanently red on every run, and would abort
	// `go test -fuzz`'s corpus replay before the mutation phase starts. The
	// gap is permanently recorded instead by the deterministic
	// TestAzureKMSEncrypt_EmptyResult_ReturnsSuccess_PoC below, which recovers
	// it safely. A fresh `go test -fuzz=FuzzAzureKeysWrapKeyResponse` run
	// still discovers it unaided within the baseline-coverage phase.
	f.Add(200, []byte(`{"value":"d3JhcHBlZC1rZXktbWF0ZXJpYWwtYnl0ZXMh","kid":"https://fuzzvault.vault.azure.net/keys/DIFFERENT-key/abc123"}`)) // wrong key name in kid — SHOULD be rejected (already checked)
	f.Add(200, []byte(`{"value":"d3JhcHBlZC1rZXktbWF0ZXJpYWwtYnl0ZXMh","kid":"not a valid url"}`))
	f.Add(400, []byte(`{"error":{"code":"BadParameter","message":"bad"}}`))
	f.Add(403, []byte(`{"error":{"code":"Forbidden","message":"denied"}}`))
	f.Add(500, []byte(``))
	f.Add(200, []byte(`not json`))
	f.Add(200, []byte(`{"value":"d3JhcHBlZC1rZXktbWF0ZXJpYWwtYnl0ZXMh"}`)) // no kid at all
	f.Add(307, []byte(``))
	f.Add(201, []byte(`{"value":"d3JhcHBlZC1rZXktbWF0ZXJpYWwtYnl0ZXMh"}`)) // 201, not the exact 200 the SDK requires

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		code := clampHTTPStatusAZKV(status)
		transport, hits := newFuzzKeyVaultTransport(code, body)

		cl, err := azkeys.NewClient(fuzzVaultURL, fakeAzureCredential{}, newFuzzKeysOptions(transport))
		if err != nil {
			t.Fatalf("test setup: azkeys.NewClient: %v", err)
		}
		mc := &mirrorAzureKMSClient{keys: cl, keyName: "requested-key", keyVersion: ""}

		var wrapped []byte
		guardPanicAZKV(t, "mirrorAzureKMSClient.mirrorEncrypt", func() {
			wrapped, err = mc.mirrorEncrypt(context.Background(), []byte("thirty-two-byte-kek-material!!!"))
		})

		// Oracle 1: fail-closed. The SDK requires EXACTLY status 200 for
		// success (runtime.HasStatusCode(httpResp, http.StatusOK) —
		// client.go:1524 in azkeys@v1.5.0) — any other status must error.
		if code != http.StatusOK && err == nil {
			t.Fatalf("BYPASS: status %d treated as success, wrapped len=%d", code, len(wrapped))
		}

		// Oracle 2 (THE FINDING): a 200 response with no usable "value" must
		// not be treated as a successful wrap. Mirrors the already-fixed
		// awssm.go SecretString=="" class of bug and this campaign's AWS KMS
		// CiphertextBlob finding, but for azkeys' WrapKeyResponse.Result.
		// Root cause: azurekms.go:240-279's real Encrypt returns/encodes
		// res.Result completely unchecked for emptiness. A success here
		// would be persisted verbatim as the wrapped-KEK envelope on disk.
		if code == http.StatusOK && err == nil {
			env, pinned, derr := mirrorDecodeEnvelope(wrapped)
			emptyCiphertext := (pinned && derr == nil && len(env.Ciphertext) == 0) || (!pinned && len(wrapped) == 0)
			if emptyCiphertext {
				t.Fatalf("BYPASS: azure-kms WrapKey returned success with an empty/missing ciphertext (azurekms.go:240-279 has no emptiness check on res.Result) -- would be persisted as a corrupt wrapped-KEK envelope")
			}
		}

		if h := atomic.LoadInt32(hits); h > azureFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake Key Vault server hit %d times for a single WrapKey call", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorEncrypt (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// FuzzAzureKeysUnwrapKeyResponse — mirrors the real call chain
// KMSKeyProvider.KEK() -> azurekms.client.Decrypt() -> validateKEK()
// (internal/crypto/kms_provider.go:73-77) against a fuzzed UnwrapKey
// response, covering both the version-pinned+MAC-present path (where the MAC
// check is expected to catch a bad/empty result) and the legacy/unpinned path
// (where azurekms.go itself has no check at all — but see Oracle 2 below:
// the provider-agnostic validateKEK downstream is still expected to catch a
// too-short/all-zero result before it is ever used as a real KEK).
// ---------------------------------------------------------------------------
func FuzzAzureKeysUnwrapKeyResponse(f *testing.F) {
	// Seeds carry a flag byte selecting legacy (0) vs version-pinned-with-MAC
	// (1) envelope shape, plus the fuzzed status/body for the UnwrapKey
	// response.
	f.Add(byte(0), 200, []byte(`{"value":"c3VwZXJzZWNyZXRrZXltYXRlcmlhbA=="}`))
	// The legacy-path empty-result seeds (the known finding this target exists
	// to find) are deliberately NOT seeded here: a seed that reproducibly
	// fails would leave `go test ./...` permanently red on every run, and
	// would abort `go test -fuzz`'s corpus replay before the mutation phase
	// starts. The gap is permanently recorded instead by the deterministic
	// TestAzureKMSDecrypt_LegacyEmptyResult_ReturnsSuccess_PoC below, which
	// recovers it safely. A fresh `go test -fuzz=FuzzAzureKeysUnwrapKeyResponse`
	// run still discovers it unaided within the baseline-coverage phase.
	f.Add(byte(1), 200, []byte(`{}`))           // <-- pinned+MAC path: MAC should catch this
	f.Add(byte(1), 200, []byte(`{"value":""}`)) // <-- pinned+MAC path: MAC should catch this
	f.Add(byte(1), 400, []byte(`{"error":{}}`))
	f.Add(byte(0), 500, []byte(``))
	f.Add(byte(0), 200, []byte(`not json`))
	f.Add(byte(1), 200, []byte(`not json`))
	f.Add(byte(2), 200, []byte(`{"value":"AAAA"}`)) // flag out of [0,1] range — exercises the clamp

	f.Fuzz(func(t *testing.T, shapeFlag byte, status int, body []byte) {
		code := clampHTTPStatusAZKV(status)
		transport, hits := newFuzzKeyVaultTransport(code, body)

		cl, err := azkeys.NewClient(fuzzVaultURL, fakeAzureCredential{}, newFuzzKeysOptions(transport))
		if err != nil {
			t.Fatalf("test setup: azkeys.NewClient: %v", err)
		}
		mc := &mirrorAzureKMSClient{keys: cl, keyName: "requested-key", keyVersion: ""}

		realPlaintext := []byte("thirty-two-byte-kek-material!!!")
		var ciphertext []byte
		pinnedWithMAC := shapeFlag%2 == 1
		if pinnedWithMAC {
			ciphertext, err = mirrorEncodeEnvelope("realversion123", []byte("real-wrapped-bytes"), realPlaintext)
			if err != nil {
				t.Fatalf("test setup: mirrorEncodeEnvelope: %v", err)
			}
		} else {
			ciphertext = []byte("legacy-unpinned-wrapped-bytes")
		}

		var plaintext []byte
		guardPanicAZKV(t, "mirrorAzureKMSClient.mirrorDecrypt", func() {
			plaintext, err = mc.mirrorDecrypt(context.Background(), ciphertext)
		})

		// Oracle 1: fail-closed. Exactly status 200 required for success.
		if code != http.StatusOK && err == nil {
			t.Fatalf("BYPASS: status %d treated as success, plaintext len=%d", code, len(plaintext))
		}

		// Oracle 2 (azurekms.go's OWN gap, legacy/unpinned path only): a 200
		// response with an empty/missing "value" must not be silently
		// accepted BY azurekms.go ITSELF as the recovered KEK when there is
		// no MAC to catch it. In the pinned+MAC-present path this is expected
		// to be caught by the MAC check (mirrorVersionMAC binds the real
		// plaintext used at Encrypt time to Version; an empty/wrong
		// res.Result will not reproduce that MAC), so this half of the oracle
		// is scoped to the unguarded case. This fires on every legacy-path
		// empty result REGARDLESS of Oracle 3 below — it is about what
		// azurekms.go itself does, not what happens further downstream.
		if code == http.StatusOK && err == nil && !pinnedWithMAC && len(plaintext) == 0 {
			t.Fatalf("BYPASS: azure-kms UnwrapKey returned success with an empty/missing plaintext on the legacy (non-pinned) path (azurekms.go:281-308 has no emptiness check on res.Result, and no MAC exists to catch it on this path)")
		}

		// Oracle 3: the ONE real downstream defense (validateKEK, called
		// unconditionally by kms_provider.go:77 on every provider including
		// Azure) must still hold under fuzzing, not just by static reading —
		// confirms a too-short/all-zero plaintext derived from a fuzzed
		// UnwrapKey response can never reach production as a real KEK, no
		// matter what azurekms.go itself did or didn't check.
		if err == nil {
			_, kekErr := mirrorValidateKEKAZKV(plaintext, "azure-kms")
			wellFormed := len(plaintext) == mirrorKEKSizeAZKV
			allZero := true
			for _, b := range plaintext {
				if b != 0 {
					allZero = false
					break
				}
			}
			if (!wellFormed || allZero) && kekErr == nil {
				t.Fatalf("BYPASS: validateKEK accepted malformed KEK material (len=%d, allZero=%v) derived from a fuzzed UnwrapKey response", len(plaintext), allZero)
			}
		}

		if h := atomic.LoadInt32(hits); h > azureFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake Key Vault server hit %d times for a single UnwrapKey call", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorDecrypt (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// FuzzAzureSecretsGetSecretResponse — mirrors internal/connect/azurekv.go's
// AzureKeyVaultConnector.GetSecret against a fuzzed GetSecret response. This
// is the POSITIVE CONTROL: the real code already checks for an empty value
// (azurekv.go:113-115), so this target is expected to stay green — it exists
// to prove that check is genuinely load-bearing under fuzzing, not merely
// correct by static reading.
// ---------------------------------------------------------------------------
func FuzzAzureSecretsGetSecretResponse(f *testing.F) {
	f.Add(200, []byte(`{"value":"s3cr3t","id":"https://fuzzvault.vault.azure.net/secrets/fuzz-secret/abc123"}`))
	f.Add(200, []byte(`{}`))
	f.Add(200, []byte(`{"value":""}`))
	f.Add(200, []byte(`{"value":null}`))
	f.Add(400, []byte(`{"error":{"code":"BadParameter","message":"bad"}}`))
	f.Add(404, []byte(`{"error":{"code":"SecretNotFound","message":"not found"}}`))
	f.Add(500, []byte(``))
	f.Add(200, []byte(`not json`))
	f.Add(200, []byte(`{"value":"s3cr3t"`)) // truncated mid-object
	f.Add(307, []byte(``))
	f.Add(201, []byte(`{"value":"s3cr3t"}`)) // 201, not the exact 200 the SDK requires

	f.Fuzz(func(t *testing.T, status int, body []byte) {
		code := clampHTTPStatusAZKV(status)
		transport, hits := newFuzzKeyVaultTransport(code, body)

		cl, err := azsecrets.NewClient(fuzzVaultURL, fakeAzureCredential{}, newFuzzSecretsOptions(transport))
		if err != nil {
			t.Fatalf("test setup: azsecrets.NewClient: %v", err)
		}

		var value string
		guardPanicAZKV(t, "mirrorConnectorGetSecretAZKV", func() {
			value, err = mirrorConnectorGetSecretAZKV(context.Background(), cl, "fuzz-secret", "")
		})

		// Oracle 1: fail-closed. Exactly status 200 required for success.
		if code != http.StatusOK && err == nil {
			t.Fatalf("BYPASS: status %d treated as success, value=%q", code, value)
		}

		// Oracle 2 (regression guard, not expected to fire): an empty value
		// must never be returned as a successful secret fetch.
		if code == http.StatusOK && err == nil && value == "" {
			t.Fatalf("BYPASS: azure-key-vault GetSecret returned success with an empty value (azurekv.go:113-115's existing check should have caught this)")
		}

		if h := atomic.LoadInt32(hits); h > azureFuzzRetryCeiling {
			t.Fatalf("RETRY STORM: fake Key Vault server hit %d times for a single GetSecret call", h)
		}
		if n := runtime.NumGoroutine(); n > 200 {
			t.Fatalf("goroutine leak: %d goroutines after mirrorConnectorGetSecretAZKV (expected O(10))", n)
		}
	})
}

// ---------------------------------------------------------------------------
// TestAzureKMSEncrypt_EmptyResult_ReturnsSuccess_PoC — single-shot,
// deterministic demonstration of the FuzzAzureKeysWrapKeyResponse finding,
// isolated from the fuzzer's random search so it can be read and re-run
// independently.
// ---------------------------------------------------------------------------
func TestAzureKMSEncrypt_EmptyResult_ReturnsSuccess_PoC(t *testing.T) {
	transport, _ := newFuzzKeyVaultTransport(200, []byte(`{"kid":"https://fuzzvault.vault.azure.net/keys/requested-key/versionABC"}`))

	cl, err := azkeys.NewClient(fuzzVaultURL, fakeAzureCredential{}, newFuzzKeysOptions(transport))
	if err != nil {
		t.Fatalf("test setup: azkeys.NewClient: %v", err)
	}
	mc := &mirrorAzureKMSClient{keys: cl, keyName: "requested-key", keyVersion: ""}

	wrapped, err := mc.mirrorEncrypt(context.Background(), []byte("thirty-two-byte-kek-material!!!"))
	if err != nil {
		t.Fatalf("expected mirrorEncrypt to return success=nil-error (demonstrating the gap), got error: %v", err)
	}
	env, pinned, derr := mirrorDecodeEnvelope(wrapped)
	if derr != nil || !pinned {
		t.Fatalf("test setup bug: expected a pinned envelope, got pinned=%v err=%v", pinned, derr)
	}
	if len(env.Ciphertext) != 0 {
		t.Fatalf("test setup bug: expected empty ciphertext, got %d bytes", len(env.Ciphertext))
	}
	t.Logf("CONFIRMED: Encrypt returned (err=nil) for a 200 response with no \"value\" field -- azurekms.go's real Encrypt (azurekms.go:240-279) has no emptiness check on res.Result, so this empty-ciphertext, MAC-valid envelope would be persisted verbatim as the wrapped-KEK blob on disk. version=%q ciphertext_len=%d", env.Version, len(env.Ciphertext))
}

// ---------------------------------------------------------------------------
// TestAzureKMSDecrypt_LegacyEmptyResult_ReturnsSuccess_PoC — single-shot
// demonstration of the FuzzAzureKeysUnwrapKeyResponse finding on the legacy
// (non-pinned) path, where no MAC exists to catch an empty/wrong result.
//
// Concrete impact, scoped honestly (same shape as this campaign's AWS KMS
// Decrypt finding): azurekms.go's own client.Decrypt has no emptiness check
// and, on this legacy path, no MAC either — genuinely a gap AT THAT LAYER.
// But it is NOT independently exploitable to reach production as a bad KEK:
// every caller reaches this through KMSKeyProvider.KEK()
// (internal/crypto/kms_provider.go:73-77), which unconditionally pipes the
// result through the shared, provider-agnostic validateKEK (mirrored above
// as mirrorValidateKEKAZKV) — an empty (0-byte) plaintext fails validateKEK's
// exact-32-byte-length check immediately and is never accepted as a real KEK.
// Recorded as a confirmed-true GAP AT THE azurekms.go LAYER, mitigated by an
// independent downstream check, not a live security bypass.
// ---------------------------------------------------------------------------
func TestAzureKMSDecrypt_LegacyEmptyResult_ReturnsSuccess_PoC(t *testing.T) {
	transport, _ := newFuzzKeyVaultTransport(200, []byte(`{}`)) // no "value" field at all

	cl, err := azkeys.NewClient(fuzzVaultURL, fakeAzureCredential{}, newFuzzKeysOptions(transport))
	if err != nil {
		t.Fatalf("test setup: azkeys.NewClient: %v", err)
	}
	mc := &mirrorAzureKMSClient{keys: cl, keyName: "requested-key", keyVersion: "some-explicit-version"}

	// A legacy (pre-version-pinning) wrapped blob: no envelope magic prefix,
	// so mirrorDecrypt's pinned branch is never taken and no MAC is checked.
	legacyCiphertext := []byte("legacy-wrapped-bytes-from-before-the-pinning-fix")

	plaintext, err := mc.mirrorDecrypt(context.Background(), legacyCiphertext)
	if err != nil {
		t.Fatalf("expected mirrorDecrypt to return success=nil-error (demonstrating the gap), got error: %v", err)
	}
	if len(plaintext) != 0 {
		t.Fatalf("test setup bug: expected empty plaintext, got %d bytes", len(plaintext))
	}
	t.Logf("CONFIRMED: Decrypt returned (plaintext=%q, err=nil) for a 200 UnwrapKey response with no \"value\" field on the legacy (non-pinned) path -- azurekms.go's real Decrypt (azurekms.go:281-308) has no emptiness check on res.Result, and no MAC exists on this path to catch it. An empty byte slice would be handed back as the recovered KEK to internal/crypto/keyprovider.go's caller.", plaintext)
}

// ---------------------------------------------------------------------------
// TestAzureKMSEncrypt_KIDKeyNameMismatch_Rejected_PoC — empirical confirmation
// (not just source reading) that azurekms.go's existing KID-name-match check
// (azurekms.go:262-272, mirrored verbatim in mirrorEncrypt) genuinely rejects
// a WrapKey response whose echoed "kid" names a DIFFERENT key than the one
// requested. This is a CLEAN result, included for the same reason the AWS
// sibling pass's PoC for its own (opposite-outcome, unchecked) KeyId mismatch
// exists: a source-read claim about a security-relevant check deserves an
// empirical demonstration, not just a citation, in both directions.
// ---------------------------------------------------------------------------
func TestAzureKMSEncrypt_KIDKeyNameMismatch_Rejected_PoC(t *testing.T) {
	respondingKID := "https://fuzzvault.vault.azure.net/keys/DIFFERENT-key-not-requested/abc123"
	body := fmt.Sprintf(`{"value":"d3JhcHBlZC1rZXktbWF0ZXJpYWwtYnl0ZXMh","kid":%q}`, respondingKID)
	transport, _ := newFuzzKeyVaultTransport(200, []byte(body))

	cl, err := azkeys.NewClient(fuzzVaultURL, fakeAzureCredential{}, newFuzzKeysOptions(transport))
	if err != nil {
		t.Fatalf("test setup: azkeys.NewClient: %v", err)
	}
	mc := &mirrorAzureKMSClient{keys: cl, keyName: "requested-key", keyVersion: ""}

	wrapped, err := mc.mirrorEncrypt(context.Background(), []byte("thirty-two-byte-kek-material!!!"))
	if err == nil {
		t.Fatalf("EXPECTED a KID-mismatch error, got success (wrapped len=%d) -- azurekms.go's kidName != c.keyName check did not fire", len(wrapped))
	}
	t.Logf("CONFIRMED: azurekms.go's real Encrypt (azurekms.go:262-272) correctly rejected a WrapKey response whose kid (%q) names a different key than requested (\"requested-key\"): %v", respondingKID, err)
}
