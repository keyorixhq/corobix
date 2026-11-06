// Package webauthnsibling is a sibling-entry-point differential harness for
// go-webauthn/webauthn v0.18.2 (Keyorix's pin).
//
// The idea: the registration (attestation) path and the authentication
// (assertion/credential) path of the library parse overlapping structures —
// authenticator data, COSE public keys, the PublicKeyCredential envelope —
// with separate entry points. The same bytes pushed through both routes must
// give the same accept/reject decision and the same parsed values. A
// disagreement is a candidate missing check on one route; it still needs
// code-level triage before anything is recorded.
//
// Route pairs (see README.md):
//
//	P1 authenticator data:  attestation object -> ParseCredentialCreationResponseBytes
//	                        vs  ParseCredentialRequestResponseBytes
//	P2 COSE credential key: registration (authData -> parse -> Verify -> stored key)
//	                        vs  assertion key path (webauthncose.ParsePublicKey on stored bytes)
//	P3 credential envelope: creation vs request parse of the shared members
//	                        (id/rawId/type/attachment/extension results), plus
//	                        Bytes vs Body vs json.Unmarshal+Parse of the same body.
//
// Routes are function fields so calibration can swap in a planted-defect
// variant for one route and prove the matching oracle fires on it.
package webauthnsibling

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

const (
	rpID     = "example.com"
	origin   = "https://example.com"
	chal     = "Y2hhbGxlbmdl" // base64url("challenge")
	createCD = `{"type":"webauthn.create","challenge":"` + chal + `","origin":"` + origin + `"}`
	getCD    = `{"type":"webauthn.get","challenge":"` + chal + `","origin":"` + origin + `"}`
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// envelope holds the PublicKeyCredential members shared by both ceremonies.
type envelope struct {
	ID     string
	RawID  []byte
	Type   string
	Attach string
	Ext    json.RawMessage // valid JSON or empty
}

func validEnvelope() envelope {
	id := []byte{0x01}
	return envelope{ID: b64(id), RawID: id, Type: "public-key"}
}

func envMap(e envelope) map[string]any {
	m := map[string]any{"id": e.ID, "rawId": b64(e.RawID), "type": e.Type}
	if e.Attach != "" {
		m["authenticatorAttachment"] = e.Attach
	}
	if len(e.Ext) > 0 {
		m["clientExtensionResults"] = e.Ext
	}
	return m
}

func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		b := []byte{major<<5 | 25, 0, 0}
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b
	}
	b := []byte{major<<5 | 26, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], uint32(n))
	return b
}

func cborText(s string) []byte { return append(cborHead(3, len(s)), s...) }

// attObjNone builds {"fmt":"none","attStmt":{},"authData":<bytes>}.
func attObjNone(authData []byte) []byte {
	b := []byte{0xa3}
	b = append(b, cborText("fmt")...)
	b = append(b, cborText("none")...)
	b = append(b, cborText("attStmt")...)
	b = append(b, 0xa0)
	b = append(b, cborText("authData")...)
	b = append(b, cborHead(2, len(authData))...)
	return append(b, authData...)
}

func creationJSON(e envelope, authData []byte) []byte {
	m := envMap(e)
	m["response"] = map[string]any{
		"clientDataJSON":    b64([]byte(createCD)),
		"attestationObject": b64(attObjNone(authData)),
	}
	out, _ := json.Marshal(m)
	return out
}

func requestJSON(e envelope, authData []byte) []byte {
	m := envMap(e)
	m["response"] = map[string]any{
		"clientDataJSON":    b64([]byte(getCD)),
		"authenticatorData": b64(authData),
		"signature":         "AA",
	}
	out, _ := json.Marshal(m)
	return out
}

// attestedAuthData builds rpIdHash | flags | counter | aaguid | credIdLen | credId | tail.
func attestedAuthData(flags byte, credID, tail []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte{}, h[:]...)
	b = append(b, flags, 0, 0, 0, 1)
	b = append(b, make([]byte, 16)...)
	b = append(b, byte(len(credID)>>8), byte(len(credID)))
	b = append(b, credID...)
	return append(b, tail...)
}

func validEC2Key() []byte {
	p := elliptic.P256().Params()
	k, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256),
		XCoord:        p.Gx.FillBytes(make([]byte, 32)),
		YCoord:        p.Gy.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		panic(err)
	}
	return k
}

func validOKPKey() []byte {
	k, err := webauthncbor.Marshal(webauthncose.OKPPublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.OctetKey), Algorithm: int64(webauthncose.AlgEdDSA)},
		Curve:         int64(webauthncose.Ed25519),
		XCoord:        bytes.Repeat([]byte{0x09}, 32),
	})
	if err != nil {
		panic(err)
	}
	return k
}

// validAuthData is an attested authData (UP|AT) carrying the EC2 test key.
func validAuthData() []byte { return attestedAuthData(0x41, []byte{0x01}, validEC2Key()) }

// routes is the set of entry points compared by the oracles.
type routes struct {
	regAuthData    func(e envelope, ad []byte) (protocol.AuthenticatorData, bool)
	assertAuthData func(e envelope, ad []byte) (protocol.AuthenticatorData, bool)
	regKey         func(key []byte) (stored []byte, ok bool)
	assertKey      func(key []byte) (parsed any, ok bool)
	regEnv         func(e envelope) (envView, bool)
	assertEnv      func(e envelope) (envView, bool)
}

type envView struct {
	ID     string
	Type   string
	RawID  []byte
	Attach protocol.AuthenticatorAttachment
	Ext    protocol.AuthenticationExtensionsClientOutputs
}

func realRoutes() routes {
	return routes{
		regAuthData: func(e envelope, ad []byte) (protocol.AuthenticatorData, bool) {
			p, err := protocol.ParseCredentialCreationResponseBytes(creationJSON(e, ad))
			if err != nil {
				return protocol.AuthenticatorData{}, false
			}
			return p.Response.AttestationObject.AuthData, true
		},
		assertAuthData: func(e envelope, ad []byte) (protocol.AuthenticatorData, bool) {
			p, err := protocol.ParseCredentialRequestResponseBytes(requestJSON(e, ad))
			if err != nil {
				return protocol.AuthenticatorData{}, false
			}
			return p.Response.AuthenticatorData, true
		},
		regKey:    registerKey,
		assertKey: func(key []byte) (any, bool) { v, err := webauthncose.ParsePublicKey(key); return v, err == nil },
		regEnv: func(e envelope) (envView, bool) {
			p, err := protocol.ParseCredentialCreationResponseBytes(creationJSON(e, validAuthData()))
			if err != nil {
				return envView{}, false
			}
			return envView{p.ID, p.Type, p.RawID, p.AuthenticatorAttachment, p.ClientExtensionResults}, true
		},
		assertEnv: func(e envelope) (envView, bool) {
			p, err := protocol.ParseCredentialRequestResponseBytes(requestJSON(e, validAuthData()))
			if err != nil {
				return envView{}, false
			}
			return envView{p.ID, p.Type, p.RawID, p.AuthenticatorAttachment, p.ClientExtensionResults}, true
		},
	}
}

// registerKey runs a full registration (fmt none) carrying key as the
// credential public key: parse, then ParsedCredentialCreationData.Verify with
// a credential-parameter policy that is neutral for this key's algorithm.
func registerKey(key []byte) ([]byte, bool) {
	credID := []byte{0x01}
	e := envelope{ID: b64(credID), RawID: credID, Type: "public-key"}
	pcc, err := protocol.ParseCredentialCreationResponseBytes(creationJSON(e, attestedAuthData(0x41, credID, key)))
	if err != nil {
		return nil, false
	}
	alg := webauthncose.AlgES256
	var pk webauthncose.PublicKeyData
	if webauthncbor.Unmarshal(key, &pk) == nil {
		alg = webauthncose.COSEAlgorithmIdentifier(pk.Algorithm)
	}
	params := []protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: alg}}
	if _, err = pcc.Verify(chal, rpID, []string{origin}, nil, nil, protocol.TopOriginDefaultVerificationMode,
		false, false, false, nil, params, protocol.AttestationPolicy{}, protocol.SignaturePolicy{}); err != nil {
		return nil, false
	}
	return pcc.Response.AttestationObject.AuthData.AttData.CredentialPublicKey, true
}
