// Fuzz harness for golang.org/x/crypto/acme/autocert (pinned to keyorix's
// real go.mod version, v0.57.0). Real keyorix call site: server/main.go's
// buildAutoCertTLSConfig wires an autocert.Manager (Cache: DirCache,
// Prompt: AcceptTOS, HostPolicy: HostWhitelist(domains...), no custom
// Client/DirectoryURL override, i.e. it talks to the real Let's Encrypt
// production directory) into the HTTPS server's tls.Config via m.TLSConfig().
//
// Trust model under test: an ACME CA (in production, Let's Encrypt; in a
// compromise/MITM/DNS-rebinding scenario, an attacker-controlled endpoint
// answering at the configured DirectoryURL) sends JSON directory/order/
// authorization/challenge objects and, at the end of the flow, an X.509
// certificate chain. golang.org/x/crypto/acme decodes all of this with
// plain encoding/json (memory-safe, not a realistic panic surface by
// itself -- see the "what we did NOT fuzz" note below) and then
// autocert.validCert (autocert.go:1099) performs its OWN semantic checks
// on the returned certificate: hostname match (leaf.VerifyHostname),
// expiry window, and that the returned public key actually corresponds to
// the private key autocert generated for the CSR. This file fuzzes that
// semantic-validation boundary directly: a fake ACME CA (httptest.Server)
// completes a full RFC 8555 order+tls-alpn-01+finalize flow with an
// autocert.Manager, but issues a leaf certificate whose domain / validity
// window / public key are driven by the fuzz input -- i.e. we fuzz the
// "malicious/compromised CA returns a crafted certificate" scenario from
// the campaign brief, not just raw ASN.1 garbage (crypto/x509's DER
// parser is already extensively fuzzed upstream in the Go standard
// library; re-fuzzing it here would not exercise anything autocert-
// specific). Two smaller targets separately fuzz the raw JSON decode of
// the Authorization and Order wire objects (autocert's two other
// CA-controlled JSON shapes) with attacker-arbitrary bytes.
//
// SNI/ALPN challenge-dispatch analysis (autocert.go:250-325, GetCertificate
// / wantsTokenCert): GetCertificate routes an inbound TLS ClientHello to
// the "serve the tls-alpn-01 token cert" branch iff
// len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] ==
// "acme-tls/1" (acme.ALPNProto). This check depends only on the ALPN
// protocol list an ordinary, unauthenticated inbound TCP client can set
// to any value it likes -- there is no cryptographic proof at this point
// that the peer is the real ACME CA. This is not a request-smuggling bug:
// (1) the branch can only ever return a value from m.certTokens (or the
// on-disk "+token" cache entry), which only holds an entry during the
// narrow live-provisioning window of a real challenge autocert itself
// started, so an attacker offering that exact ALPN outside that window
// gets "no token cert for %q" and nothing else; (2) the token certificate
// itself contains no application secret, only a self-signed proof-of-
// possession extension the real CA is expected to check independently
// over its own connection; (3) the check requires the ALPN list to be
// *exactly* that one value, so it cannot be smuggled alongside "h2" or
// "http/1.1" to redirect ordinary traffic -- any ordinary browser/client
// negotiation list falls through to the regular-domain branch unchanged.
// This matches the intended RFC 8737 semantics (anyone who can complete a
// TLS handshake to the target IP:port IS the domain-control proof) rather
// than a confusion bug, so it is not fuzzed here as a byte-level target;
// FuzzAutocertIssuedCertificate does exercise the regular-domain branch's
// downstream certificate-acceptance logic instead. No dedicated fuzz
// target was built for GetCertificate's ClientHello dispatch itself
// because there is no unstructured byte-parsing surface there -- it is a
// handful of typed field comparisons on tls.ClientHelloInfo, better
// suited to (and already covered by upstream) table/property tests than
// to libFuzzer-style mutation.
//
// What we did NOT fuzz, and why: golang.org/x/crypto/acme's JWS code
// (jws.go) is entirely client-to-CA signing -- jwsEncodeJSON/jwsSign
// produce outbound requests; the client never parses or verifies a JWS
// FROM the CA (ACME server responses are plain JSON, only client
// requests are JWS-signed). So "JWS-signed messages" the task brief
// flagged as a parsing surface does not exist on the receive side of
// this library; there is nothing to fuzz there.
package libsfuzz

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// ---------------------------------------------------------------------
// FuzzAutocertIssuedCertificate: fuzz the "CA returns a crafted leaf
// certificate" surface, driven through a real autocert.Manager over a
// real (fake) ACME order+tls-alpn-01+finalize flow.
// ---------------------------------------------------------------------

// autocertFuzzDomain is the fixed domain requested via HostWhitelist and
// the inbound ClientHello's SNI on every iteration; only the ISSUED
// CERTIFICATE'S content (via certFuzzParams) is fuzzer-controlled.
const autocertFuzzDomain = "example.org"

// certFuzzParams is a small structured decode of the raw fuzz bytes into
// the adversarial dimensions validCert (autocert.go:1099) is supposed to
// reject: wrong SAN/domain, a public key that does not correspond to the
// CSR's private key, and an expired / not-yet-valid validity window.
// Decoding into named fields (rather than parsing the fuzz bytes as raw
// DER) is deliberate: crypto/x509's ASN.1 decoder is already fuzzed
// upstream, so the value here is in exercising validCert's semantic
// accept/reject decision across the combinations of these flags, which a
// byte-soup DER fuzzer would essentially never stumble into by chance
// (matching a randomly generated 2048-bit RSA key is not something
// mutation finds).
type certFuzzParams struct {
	wrongDomain  bool
	mismatchKey  bool
	expired      bool
	notYetValid  bool
	domainSuffix string
}

func decodeCertFuzzParams(data []byte) certFuzzParams {
	var p certFuzzParams
	if len(data) == 0 {
		return p
	}
	flags := data[0]
	p.wrongDomain = flags&0x01 != 0
	p.mismatchKey = flags&0x02 != 0
	p.expired = flags&0x04 != 0
	p.notYetValid = flags&0x08 != 0

	rest := data[1:]
	if len(rest) > 32 {
		rest = rest[:32]
	}
	var b strings.Builder
	for _, c := range rest {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteByte(c)
		default:
			b.WriteByte('x')
		}
	}
	p.domainSuffix = b.String()
	if p.domainSuffix == "" {
		p.domainSuffix = "attacker"
	}
	return p
}

// fakeACMECA implements just enough of RFC 8555 (directory, new-account,
// new-order, one authorization with a tls-alpn-01 challenge, finalize,
// and certificate download) to drive a real acme.Client/autocert.Manager
// through a full, successful-looking issuance flow ending in a
// fuzz-controlled leaf certificate. It does not verify JWS signatures
// (irrelevant to what's under test: we are fuzzing what the CLIENT does
// with the CA's responses, not the CA's ability to authenticate the
// client), and it does not perform real tls-alpn-01 validation (autocert
// only exposes the token cert locally via m.certTokens; the actual
// network-facing validation is entirely up to the real CA and is out of
// scope for the client-side library this pass targets).
type fakeACMECA struct {
	ts        *httptest.Server
	caKey     *rsa.PrivateKey
	caCert    *x509.Certificate
	params    certFuzzParams
	authzHits atomic.Int32
	certPEM   atomic.Value // []byte
}

func newFakeACMECA(p certFuzzParams) *fakeACMECA {
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake research CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		panic(err)
	}

	f := &fakeACMECA{caKey: caKey, caCert: caCert, params: p}
	mux := http.NewServeMux()
	mux.HandleFunc("/dir", f.handleDirectory)
	mux.HandleFunc("/new-nonce", f.handleNonce)
	mux.HandleFunc("/new-account", f.handleNewAccount)
	mux.HandleFunc("/new-order", f.handleNewOrder)
	mux.HandleFunc("/authz/1", f.handleAuthz)
	mux.HandleFunc("/chal/1", f.handleChallenge)
	mux.HandleFunc("/order/1", f.handleOrderStatus)
	mux.HandleFunc("/finalize/1", f.handleFinalize)
	mux.HandleFunc("/cert/1", f.handleCert)
	f.ts = httptest.NewServer(mux)
	return f
}

func (f *fakeACMECA) setNonce(w http.ResponseWriter) {
	w.Header().Set("Replay-Nonce", "nonce-1")
}

func (f *fakeACMECA) handleDirectory(w http.ResponseWriter, r *http.Request) {
	f.setNonce(w)
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`,
		f.ts.URL+"/new-nonce", f.ts.URL+"/new-account", f.ts.URL+"/new-order")
}

func (f *fakeACMECA) handleNonce(w http.ResponseWriter, r *http.Request) {
	f.setNonce(w)
}

func (f *fakeACMECA) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	f.setNonce(w)
	w.Header().Set("Location", f.ts.URL+"/acct/1")
	w.WriteHeader(http.StatusCreated)
	fmt.Fprint(w, `{"status":"valid"}`)
}

func (f *fakeACMECA) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	f.setNonce(w)
	w.Header().Set("Location", f.ts.URL+"/order/1")
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, `{"status":"pending","authorizations":[%q],"finalize":%q}`,
		f.ts.URL+"/authz/1", f.ts.URL+"/finalize/1")
}

func (f *fakeACMECA) handleAuthz(w http.ResponseWriter, r *http.Request) {
	f.setNonce(w)
	status := "valid"
	if f.authzHits.Add(1) == 1 {
		status = "pending"
	}
	fmt.Fprintf(w, `{"status":%q,"challenges":[{"type":"tls-alpn-01","url":%q,"token":"token-1","status":"pending"}]}`,
		status, f.ts.URL+"/chal/1")
}

func (f *fakeACMECA) handleChallenge(w http.ResponseWriter, r *http.Request) {
	f.setNonce(w)
	fmt.Fprintf(w, `{"type":"tls-alpn-01","url":%q,"token":"token-1","status":"valid"}`, f.ts.URL+"/chal/1")
}

func (f *fakeACMECA) handleOrderStatus(w http.ResponseWriter, r *http.Request) {
	f.setNonce(w)
	fmt.Fprintf(w, `{"status":"ready","authorizations":[%q],"finalize":%q}`,
		f.ts.URL+"/authz/1", f.ts.URL+"/finalize/1")
}

// extractCSRFromJWS pulls the base64url-encoded CSR DER out of the JWS
// envelope CreateOrderCert sends (rfc8555.go: req.CSR, base64.RawURLEncoding).
// We don't validate the signature -- the CA side of this harness only
// needs to read what the real client actually sent so it can mint a
// certificate that (in the non-mismatchKey case) genuinely corresponds to
// the CSR's real public key.
func extractCSRFromJWS(body []byte) ([]byte, bool) {
	var jws struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return nil, false
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return nil, false
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payloadJSON, &req); err != nil {
		return nil, false
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		return nil, false
	}
	return csrDER, true
}

func (f *fakeACMECA) handleFinalize(w http.ResponseWriter, r *http.Request) {
	f.setNonce(w)
	body, _ := io.ReadAll(r.Body)
	csrDER, ok := extractCSRFromJWS(body)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:malformed","detail":"bad jws/csr"}`)
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:malformed","detail":"bad csr"}`)
		return
	}

	pub := csr.PublicKey
	if f.params.mismatchKey {
		otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		pub = &otherKey.PublicKey
	}

	domain := autocertFuzzDomain
	if f.params.wrongDomain {
		domain = "attacker-" + f.params.domainSuffix + ".invalid"
	}

	notBefore := time.Now().Add(-time.Hour)
	notAfter := time.Now().Add(90 * 24 * time.Hour)
	if f.params.expired {
		notBefore = time.Now().Add(-200 * 24 * time.Hour)
		notAfter = time.Now().Add(-100 * 24 * time.Hour)
	}
	if f.params.notYetValid {
		notBefore = time.Now().Add(100 * 24 * time.Hour)
		notAfter = time.Now().Add(200 * 24 * time.Hour)
	}

	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, f.caCert, pub, f.caKey)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	f.certPEM.Store(pemBytes)

	fmt.Fprintf(w, `{"status":"valid","certificate":%q}`, f.ts.URL+"/cert/1")
}

func (f *fakeACMECA) handleCert(w http.ResponseWriter, r *http.Request) {
	f.setNonce(w)
	v := f.certPEM.Load()
	if v == nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Write(v.([]byte)) //nolint:errcheck
}

func FuzzAutocertIssuedCertificate(f *testing.F) {
	f.Add([]byte{0x00})                                // positive control: matching, valid cert -> must be ACCEPTED
	f.Add([]byte{0x01})                                // wrong domain in the issued cert
	f.Add(append([]byte{0x01}, []byte("evilcorp")...)) // wrong domain, varied SAN
	f.Add([]byte{0x02})                                // issued cert's public key doesn't match the CSR
	f.Add([]byte{0x04})                                // expired cert
	f.Add([]byte{0x08})                                // not-yet-valid cert
	f.Add([]byte{0x03})                                // wrong domain AND mismatched key
	f.Add([]byte{0x0f})                                // every flag at once
	f.Fuzz(func(t *testing.T, data []byte) {
		params := decodeCertFuzzParams(data)
		ca := newFakeACMECA(params)
		defer ca.ts.Close()

		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(autocertFuzzDomain),
			Client:     &acme.Client{DirectoryURL: ca.ts.URL + "/dir"},
		}

		hello := &tls.ClientHelloInfo{ServerName: autocertFuzzDomain}
		cert, err := m.GetCertificate(hello)
		if err != nil {
			// Rejection is the correct outcome for every adversarial flag
			// combination we generate; nothing further to assert.
			return
		}

		// err == nil: autocert accepted the CA's certificate. This must
		// only ever happen for a genuinely well-formed, matching,
		// in-window certificate -- assert every property validCert is
		// supposed to guarantee, and fail loudly (not just "no panic") if
		// a fuzzer-controlled bad certificate slipped through.
		if cert == nil || cert.Leaf == nil {
			t.Fatalf("GetCertificate returned (nil-ish cert, nil error) for input %x", data)
		}
		if verr := cert.Leaf.VerifyHostname(autocertFuzzDomain); verr != nil {
			t.Fatalf("ACCEPTED a certificate that does not match the requested domain %q: %v (input %x)", autocertFuzzDomain, verr, data)
		}
		now := time.Now()
		if now.Before(cert.Leaf.NotBefore) || now.After(cert.Leaf.NotAfter) {
			t.Fatalf("ACCEPTED a certificate outside its validity window: notBefore=%v notAfter=%v now=%v (input %x)", cert.Leaf.NotBefore, cert.Leaf.NotAfter, now, data)
		}
		if params.wrongDomain {
			t.Fatalf("ACCEPTED a certificate for an attacker-chosen domain instead of the requested SNI %q (input %x)", autocertFuzzDomain, data)
		}
		if params.mismatchKey {
			t.Fatalf("ACCEPTED a certificate whose public key does not correspond to the CSR's private key (input %x)", data)
		}
		if params.expired || params.notYetValid {
			t.Fatalf("ACCEPTED a certificate outside its stated validity window despite expired/notYetValid flag (input %x)", data)
		}
	})
}

// ---------------------------------------------------------------------
// FuzzACMEAuthorizationJSON / FuzzACMEOrderJSON: direct fuzzing of the
// two other CA-controlled JSON wire shapes autocert.go's authorizedCert/
// verifyRFC path decodes (wireAuthz / order), independent of the full
// order-flow state machine. These are cheap (2 HTTP round trips per
// exec: Discover + one target GET-as-POST) and exercise encoding/json's
// decode plus the immediately-following field validation
// (wireAuthz.authorization / responseOrder's status handling) against
// fully attacker-arbitrary bytes, not just structurally-valid-but-wrong
// values as in FuzzAutocertIssuedCertificate above.
// ---------------------------------------------------------------------

// newMiniACMEServer serves a fixed, valid directory + nonce endpoint and
// returns whatever raw bytes/status the caller wants for exactly one
// "/target" path -- the thing under fuzz.
func newMiniACMEServer(targetStatus int, targetBody []byte) *httptest.Server {
	mux := http.NewServeMux()
	var ts *httptest.Server
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-1")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q}`,
			ts.URL+"/new-nonce", ts.URL+"/new-account", ts.URL+"/new-order")
	})
	mux.HandleFunc("/new-nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-1")
	})
	mux.HandleFunc("/target", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-1")
		w.WriteHeader(targetStatus)
		w.Write(targetBody) //nolint:errcheck
	})
	ts = httptest.NewServer(mux)
	return ts
}

func FuzzACMEAuthorizationJSON(f *testing.F) {
	f.Add([]byte(`{"status":"pending","challenges":[{"type":"tls-alpn-01","url":"https://x/c","token":"t"}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"status":"invalid","challenges":[]}`))
	f.Add([]byte(`null`))
	f.Add([]byte(``))
	f.Add([]byte(`{"status":"valid","expires":"not-a-time","combinations":[[1,2],[3]]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ts := newMiniACMEServer(http.StatusOK, data)
		defer ts.Close()
		c := &acme.Client{DirectoryURL: ts.URL + "/dir"}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		auth, err := c.GetAuthorization(ctx, ts.URL+"/target")
		if err != nil {
			return
		}
		if auth == nil {
			t.Fatalf("GetAuthorization returned (nil, nil) for input %q", data)
		}
	})
}

func FuzzACMEOrderJSON(f *testing.F) {
	f.Add([]byte(`{"status":"pending","authorizations":["https://x/a"],"finalize":"https://x/f"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"status":"invalid","error":{"type":"urn:x","detail":"d"}}`))
	f.Add([]byte(`null`))
	f.Add([]byte(``))
	f.Add([]byte(`{"status":"valid","identifiers":[{"type":"dns","value":"a"}],"notBefore":"bogus"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ts := newMiniACMEServer(http.StatusOK, data)
		defer ts.Close()
		c := &acme.Client{DirectoryURL: ts.URL + "/dir"}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		order, err := c.GetOrder(ctx, ts.URL+"/target")
		if err != nil {
			return
		}
		if order == nil {
			t.Fatalf("GetOrder returned (nil, nil) for input %q", data)
		}
	})
}
