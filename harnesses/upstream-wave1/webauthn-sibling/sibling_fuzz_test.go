package webauthnsibling

import (
	"encoding/json"
	"strings"
	"testing"

	"fuzzcorpus/fuzzguard"
)

const maxInput = 1 << 16

func report(t *testing.T, label string, v []string) {
	t.Helper()
	if len(v) > 0 {
		// Oracle names and count only: never print input bytes.
		t.Fatalf("%s: %d sibling-route disagreement(s): %s", label, len(v), strings.Join(v, ", "))
	}
}

func guard(t *testing.T, label string, fn func()) {
	t.Helper()
	fuzzguard.FuzzGuard(t.Fatalf, label, fn)
}

// FuzzWebAuthnSiblingAuthData (P1): authenticator-data bytes through
// registration (attestation object) vs assertion parsing.
func FuzzWebAuthnSiblingAuthData(f *testing.F) {
	for _, ad := range seedAuthData() {
		f.Add(ad)
	}
	r := realRoutes()
	f.Fuzz(func(t *testing.T, ad []byte) {
		if len(ad) > maxInput {
			t.Skip()
		}
		guard(t, "P1", func() { report(t, "P1", oracleAuthData(r, validEnvelope(), ad)) })
	})
}

// FuzzWebAuthnSiblingKey (P2): COSE key bytes through registration vs the
// assertion key path.
func FuzzWebAuthnSiblingKey(f *testing.F) {
	for _, k := range seedKeys() {
		f.Add(k)
	}
	f.Add(unusableKey())
	r := realRoutes()
	f.Fuzz(func(t *testing.T, key []byte) {
		if len(key) > maxInput {
			t.Skip()
		}
		guard(t, "P2", func() { report(t, "P2", oracleKey(r, key)) })
	})
}

// FuzzWebAuthnSiblingEnvelope (P3a): shared PublicKeyCredential members
// through creation vs request parsing.
func FuzzWebAuthnSiblingEnvelope(f *testing.F) {
	f.Add("AQ", []byte{1}, "public-key", "platform", []byte(`{}`))
	f.Add("\n", []byte{}, "public-key", "", []byte(nil))
	f.Add("AQ", []byte{1}, "public-key", "cross-platform", []byte(`{"appid":true}`))
	r := realRoutes()
	f.Fuzz(func(t *testing.T, id string, raw []byte, typ, attach string, ext []byte) {
		if len(id) > 4096 || len(raw) > 4096 || len(ext) > 4096 {
			t.Skip()
		}
		e := envelope{ID: id, RawID: raw, Type: typ, Attach: attach}
		if json.Valid(ext) {
			e.Ext = ext
		}
		guard(t, "P3a", func() { report(t, "P3a", oracleEnvelope(r, e)) })
	})
}

// FuzzWebAuthnSiblingBody (P3b): the same raw body through the Bytes, Body
// and json.Unmarshal+Parse entry points, for creation and request.
func FuzzWebAuthnSiblingBody(f *testing.F) {
	f.Add(creationJSON(validEnvelope(), validAuthData()))
	f.Add(requestJSON(validEnvelope(), validAuthData()))
	f.Add([]byte(`{"id":"AQ","rawId":"AQ","type":"public-key","response":{}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > maxInput {
			t.Skip()
		}
		guard(t, "P3b", func() { report(t, "P3b", oracleBody(body)) })
	})
}
