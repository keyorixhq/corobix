package webauthnsibling

import (
	"bytes"
	"encoding/json"
	"reflect"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Oracles return violation names only — never input bytes (rule: a
// disagreement is reported by oracle name and count; inputs go to the private
// crashers tree via the fuzz engine's saved corpus, not to logs).

const (
	oAuthDataDecision = "O1a:authdata-decision-differs-registration-vs-assertion"
	oAuthDataValues   = "O1b:authdata-values-differ-registration-vs-assertion"
	oKeyRejectedByReg = "O2c:assertion-usable-key-rejected-by-registration"
	oKeyValues        = "O2b:key-value-differs-after-registration-roundtrip"
	oKeyUsability     = "O2d:key-usability-changed-by-registration-roundtrip"
	oKeyUnusable      = "O2a:registration-enrolls-key-assertion-cannot-use"
	oEnvDecision      = "O3a:envelope-decision-differs-creation-vs-request"
	oEnvValues        = "O3b:envelope-values-differ-creation-vs-request"
	oBodyDecision     = "O3c:body-api-decision-differs"
	oBodyValues       = "O3d:body-api-values-differ"
)

// hasAT reports the attested-credential-data flag of raw authenticator data.
func hasAT(ad []byte) bool { return len(ad) > 32 && ad[32]&0x40 != 0 }

// oracleAuthData (P1): the same authenticator-data bytes through the
// registration route (inside an attestation object) and the assertion route.
//
// Waiver W1 (known, by design): registration requires the AT flag, assertion
// does not, so with AT clear only "registration rejects" is expected; the
// decision comparison then does not apply. Canary: TestCanaryW1.
func oracleAuthData(r routes, e envelope, ad []byte) []string {
	reg, regOK := r.regAuthData(e, ad)
	as, asOK := r.assertAuthData(e, ad)
	var v []string
	if !hasAT(ad) && !waiversOff() {
		return v
	}
	if regOK != asOK {
		return append(v, oAuthDataDecision)
	}
	if regOK && !reflect.DeepEqual(reg, as) {
		v = append(v, oAuthDataValues)
	}
	return v
}

// oracleKey (P2): a COSE key through registration vs the assertion key path.
//
// Waiver W2 (known, by design of fmt=none): registration only decodes the key
// into PublicKeyData to read its algorithm, so it enrolls a key that
// webauthncose.ParsePublicKey later rejects (both the submitted and the
// stored form). Only the "rejected in both forms" case is waived; every other
// combination is compared. Canary: TestCanaryW2.
func oracleKey(r routes, key []byte) []string {
	stored, regOK := r.regKey(key)
	direct, directOK := r.assertKey(key)
	if !regOK {
		if directOK {
			return []string{oKeyRejectedByReg}
		}
		return nil
	}
	sv, storedOK := r.assertKey(stored)
	switch {
	case directOK && storedOK:
		if !reflect.DeepEqual(direct, sv) || webauthncose.DisplayPublicKey(key) != webauthncose.DisplayPublicKey(stored) {
			return []string{oKeyValues}
		}
	case directOK != storedOK:
		return []string{oKeyUsability}
	default:
		if waiversOff() {
			return []string{oKeyUnusable}
		}
	}
	return nil
}

// oracleEnvelope (P3a): identical shared members through creation and request.
func oracleEnvelope(r routes, e envelope) []string {
	if len(e.Ext) > 0 && !json.Valid(e.Ext) {
		e.Ext = nil
	}
	reg, regOK := r.regEnv(e)
	as, asOK := r.assertEnv(e)
	if regOK != asOK {
		return []string{oEnvDecision}
	}
	if regOK && !(reg.ID == as.ID && reg.Type == as.Type && bytes.Equal(reg.RawID, as.RawID) &&
		reg.Attach == as.Attach && reflect.DeepEqual(reg.Ext, as.Ext)) {
		return []string{oEnvValues}
	}
	return nil
}

// oracleBody (P3b): the same raw body through ParseCredential*ResponseBytes,
// *Body (io.Reader) and json.Unmarshal + Parse.
func oracleBody(body []byte) []string {
	var v []string
	add := func(n string) {
		for _, x := range v {
			if x == n {
				return
			}
		}
		v = append(v, n)
	}
	{
		a, ea := protocol.ParseCredentialCreationResponseBytes(body)
		b, eb := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(body))
		var ccr protocol.CredentialCreationResponse
		var c *protocol.ParsedCredentialCreationData
		ec := json.Unmarshal(body, &ccr)
		if ec == nil {
			c, ec = ccr.Parse()
		}
		cmp(add, ea == nil, eb == nil, ec == nil, a, b, c)
	}
	{
		a, ea := protocol.ParseCredentialRequestResponseBytes(body)
		b, eb := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body))
		var car protocol.CredentialAssertionResponse
		var c *protocol.ParsedCredentialAssertionData
		ec := json.Unmarshal(body, &car)
		if ec == nil {
			c, ec = car.Parse()
		}
		cmp(add, ea == nil, eb == nil, ec == nil, a, b, c)
	}
	return v
}

func cmp[T any](add func(string), okA, okB, okC bool, a, b, c *T) {
	if okA != okB || okA != okC {
		add(oBodyDecision)
		return
	}
	if okA && (!reflect.DeepEqual(a, b) || !reflect.DeepEqual(a, c)) {
		add(oBodyValues)
	}
}
