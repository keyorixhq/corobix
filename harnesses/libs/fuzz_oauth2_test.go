// fuzz_oauth2_test.go — golang.org/x/oauth2: the token-exchange response parser
// keyorix's SSO login flow (internal/core/sso.go, CompleteSSO) hands an IdP-controlled
// HTTP response body to. sso.go itself generates/stores/validates the CSRF state and
// PKCE verifier and uses a fixed, operator-configured redirect_url — none of that is
// x/oauth2's concern. What IS x/oauth2's concern, and what this target exercises, is
// Exchange()'s own JSON/HTTP parsing of the token endpoint's response: a malicious or
// broken IdP (or a MITM on that leg) controls this body completely, and a panic there
// would take down the request goroutine handling every login.
//
// The corpus below is fed through a REAL httptest.Server so Exchange() runs its actual
// HTTP + JSON parsing code path, not a reimplementation of it.
package libsfuzz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/oauth2"
)

var (
	oauth2RespMu   sync.Mutex
	oauth2RespBody []byte

	oauth2Srv     *httptest.Server
	oauth2SrvOnce sync.Once
)

// oauth2TokenServer lazily starts one long-lived httptest.Server per test process and
// serves whatever oauth2RespBody currently holds as an application/json response to
// every token request. One server reused across the whole fuzz run (rather than one
// per input) keeps exec/sec high; go's native fuzzer runs each worker's Fuzz function
// calls sequentially within that worker process, so the shared body var is never
// touched concurrently within a single worker.
func oauth2TokenServer() *httptest.Server {
	oauth2SrvOnce.Do(func() {
		oauth2Srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			oauth2RespMu.Lock()
			body := oauth2RespBody
			oauth2RespMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		}))
	})
	return oauth2Srv
}

// ---- golang.org/x/oauth2: token-exchange response parsing (keyorix sso.go CompleteSSO
// -> p.OAuth.Exchange). Adversarial/malformed IdP token responses, real HTTP+JSON path.
func FuzzOAuth2TokenExchange(f *testing.F) {
	srv := oauth2TokenServer()
	cfg := &oauth2.Config{
		ClientID:     "keyorix-test-client",
		ClientSecret: "keyorix-test-secret",
		Endpoint:     oauth2.Endpoint{TokenURL: srv.URL},
	}

	// Realistic-plus-adversarial seed corpus: valid shapes, missing required fields,
	// wrong types, huge values, extra/unexpected fields, duplicate keys, and non-object
	// top-level JSON.
	seeds := [][]byte{
		// Valid-shaped response (what a real IdP sends).
		[]byte(`{"access_token":"AbC123","token_type":"Bearer","expires_in":3600,"refresh_token":"r-1","id_token":"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig","scope":"openid profile email"}`),
		// Missing access_token entirely.
		[]byte(`{"token_type":"Bearer","expires_in":3600}`),
		[]byte(`{}`),
		// access_token wrong type (number instead of string).
		[]byte(`{"access_token":123,"token_type":"Bearer"}`),
		// expires_in wrong type (string instead of number).
		[]byte(`{"access_token":"x","token_type":"Bearer","expires_in":"3600"}`),
		// expires_in absurdly large / out of int64 range.
		[]byte(`{"access_token":"x","expires_in":999999999999999999999999999999}`),
		// expires_in negative.
		[]byte(`{"access_token":"x","expires_in":-99999}`),
		// expires_in null.
		[]byte(`{"access_token":"x","expires_in":null}`),
		// expires_in as float / scientific notation overflow.
		[]byte(`{"access_token":"x","expires_in":1e400}`),
		// Duplicate keys (last-wins per encoding/json, but exercise it anyway).
		[]byte(`{"access_token":"first","access_token":"second","token_type":"Bearer"}`),
		// Deeply nested / extra unexpected fields.
		[]byte(`{"access_token":"x","token_type":"Bearer","extra":{"a":{"b":{"c":[1,2,3,{"d":true}]}}}}`),
		// scope as an array instead of a space-delimited string.
		[]byte(`{"access_token":"x","token_type":"Bearer","scope":["openid","profile"]}`),
		// error + access_token both present (ambiguous/contradictory response).
		[]byte(`{"access_token":"x","error":"invalid_grant","error_description":"bad code"}`),
		[]byte(`{"error":"invalid_grant"}`),
		[]byte(`{"error":"invalid_grant","error_description":"` + strings.Repeat("A", 8192) + `"}`),
		// Non-object top-level JSON.
		[]byte(`[]`),
		[]byte(`[1,2,3]`),
		[]byte(`"just a string"`),
		[]byte(`null`),
		[]byte(`123456`),
		[]byte(`true`),
		// Malformed JSON.
		[]byte(``),
		[]byte(`{`),
		[]byte(`{"access_token":`),
		[]byte(`not json at all`),
		[]byte(`{"access_token":"x",}`), // trailing comma
		// Huge string value.
		[]byte(`{"access_token":"` + strings.Repeat("A", 200000) + `","token_type":"Bearer"}`),
		// id_token present but garbage (Exchange itself doesn't verify it — sso.go's
		// verifyIDToken does, separately, and that's covered by FuzzJWTParseIDToken).
		[]byte(`{"access_token":"x","token_type":"Bearer","id_token":"not-a-jwt"}`),
		// token_type unexpected casing / value.
		[]byte(`{"access_token":"x","token_type":"bEaReR"}`),
		[]byte(`{"access_token":"x","token_type":12345}`),
		// Null bytes / control characters embedded in a string value.
		[]byte("{\"access_token\":\"x\\u0000y\",\"token_type\":\"Bearer\"}"),
		// Unicode edge cases.
		[]byte(`{"access_token":"x","token_type":"Bearer","scope":"\ud800"}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, body []byte) {
		oauth2RespMu.Lock()
		oauth2RespBody = body
		oauth2RespMu.Unlock()

		tok, err := cfg.Exchange(context.Background(), "test-code")
		if err != nil || tok == nil {
			return
		}
		// Touch the same accessors keyorix's own CompleteSSO does immediately after
		// Exchange (sso.go: tok.Extra("id_token"), and implicitly tok.Valid()/expiry
		// bookkeeping elsewhere in the oauth2.Token lifecycle) so a panic hiding in
		// those paths is reachable too, not just in the raw unmarshal.
		_ = tok.Valid()
		_, _ = tok.Extra("id_token").(string)
		_ = tok.Type()
	})
}
