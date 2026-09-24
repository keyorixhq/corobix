// Structural generator for genuinely valid, XML-DSig-signed SAML Responses.
//
// FuzzSAMLParseXMLResponse (fuzz_test.go) mutates raw bytes with no notion of
// SAML/XML-DSig structure. Against a 954-seed real fuzzing-campaign corpus,
// that produced 0% coverage across the entire goxmldsig verification engine
// (validate.go's Validate/validateSignature/verifySignedInfo/digest/transform/
// verifyCertificate/findSignature) and left crewjam/saml's own
// validateAssertion/validateAudienceRestriction/parseAssertion/
// parseEncryptedAssertion also at 0% -- no random mutation ever reconstructs
// a well-formed signed XML structure with a matching digest and RSA
// signature. This file builds one, using the libraries' own legitimate
// construction/signing APIs (crewjam/saml's *.Element() methods plus
// goxmldsig's SigningContext -- the same recipe crewjam/saml's own
// identity_provider.go IdpAuthnRequest.MakeAssertionEl/MakeResponse use to
// act as an IDP), so a fuzzer mutating from it starts inside the structurally
// valid region instead of searching for it blindly.
package libsfuzz

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

const (
	testIDPEntityID = "https://idp.example.com/metadata"
	testSPEntityID  = "https://sp.example.com/saml/metadata"
	testAcsURL      = "https://sp.example.com/saml/acs"
	testRequestID   = "id-1"
)

// samlFixture bundles a ServiceProvider that trusts a freshly generated
// self-signed IDP certificate, the IDP's signing key, and a fixed instant
// both crewjam/saml's and goxmldsig's clocks are pinned to.
type samlFixture struct {
	sp      *saml.ServiceProvider
	key     *rsa.PrivateKey
	certDER []byte
	now     time.Time
	cur     url.URL
}

// newSAMLFixture builds the fixture and freezes "now". Freezing matters
// because crewjam/saml enforces MaxIssueDelay = 90 * time.Second
// (service_provider.go) on both Response.IssueInstant and
// Assertion.IssueInstant; a template signed once before a 90s+ fuzz run
// would otherwise start failing on expiry purely from wall-clock drift
// mid-run (see the "Test cert clock-bombs" lesson: mint wide validity
// windows and/or pin the clock, don't race real time).
func newSAMLFixture() *samlFixture {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	now := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}

	idp := saml.IDPSSODescriptor{}
	idp.KeyDescriptors = []saml.KeyDescriptor{{
		Use: "signing",
		KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
			X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(certDER)}},
		}},
	}}

	sp := &saml.ServiceProvider{
		EntityID:    testSPEntityID,
		AcsURL:      url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/acs"},
		MetadataURL: url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/metadata"},
		IDPMetadata: &saml.EntityDescriptor{
			EntityID:          testIDPEntityID,
			IDPSSODescriptors: []saml.IDPSSODescriptor{idp},
		},
	}

	// Pin both libraries' clocks to the same fixed instant used to mint the
	// assertion/response below.
	saml.TimeNow = func() time.Time { return now }
	saml.Clock = dsig.NewFakeClockAt(now)

	return &samlFixture{
		sp:      sp,
		key:     key,
		certDER: certDER,
		now:     now,
		cur:     url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/acs"},
	}
}

func randHex() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// buildSignedAssertion constructs a structurally and cryptographically valid
// SAML Assertion and signs it with the fixture's IDP key using goxmldsig's
// own SigningContext -- the library's legitimate signing API, the same one
// crewjam/saml's IdpAuthnRequest.MakeAssertionEl uses internally. Returns the
// typed Assertion (with Signature populated) so callers can either embed it
// in a Response via the normal field or serialize it standalone.
func (fx *samlFixture) buildSignedAssertion(nameID string) *saml.Assertion {
	assertion := &saml.Assertion{
		ID:           "assertion-" + randHex(),
		IssueInstant: fx.now,
		Version:      "2.0",
		Issuer:       saml.Issuer{Value: testIDPEntityID},
		Subject: &saml.Subject{
			NameID: &saml.NameID{
				Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
				Value:  nameID,
			},
			SubjectConfirmations: []saml.SubjectConfirmation{{
				Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &saml.SubjectConfirmationData{
					InResponseTo: testRequestID,
					NotOnOrAfter: fx.now.Add(time.Hour),
					Recipient:    testAcsURL,
				},
			}},
		},
		Conditions: &saml.Conditions{
			NotBefore:    fx.now.Add(-time.Minute),
			NotOnOrAfter: fx.now.Add(time.Hour),
			AudienceRestrictions: []saml.AudienceRestriction{{
				Audience: saml.Audience{Value: testSPEntityID},
			}},
		},
	}

	assertionEl := assertion.Element()

	keyStore := dsig.TLSCertKeyStore(tls.Certificate{
		Certificate: [][]byte{fx.certDER},
		PrivateKey:  fx.key,
	})
	signingContext := dsig.NewDefaultSigningContext(keyStore)
	signingContext.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := signingContext.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		panic(err)
	}

	signedAssertionEl, err := signingContext.SignEnveloped(assertionEl)
	if err != nil {
		panic(err)
	}
	sigEl := signedAssertionEl.ChildElements()[len(signedAssertionEl.ChildElements())-1]
	assertion.Signature = sigEl
	return assertion
}

// buildSignedResponse wraps a signed Assertion in an unsigned Response -- a
// valid, common SAML pattern where only the Assertion itself carries a
// signature (crewjam/saml's parseResponse treats this as
// signatureRequired-at-the-assertion-level, the same path
// FuzzSAMLParseXMLResponse's raw-byte corpus never reaches).
func (fx *samlFixture) buildSignedResponse(nameID string) ([]byte, *saml.Assertion) {
	assertion := fx.buildSignedAssertion(nameID)

	response := &saml.Response{
		ID:           "response-" + randHex(),
		InResponseTo: testRequestID,
		IssueInstant: fx.now,
		Version:      "2.0",
		Destination:  testAcsURL,
		Issuer:       &saml.Issuer{Value: testIDPEntityID},
		Status: saml.Status{
			StatusCode: saml.StatusCode{Value: saml.StatusSuccess},
		},
		Assertion: assertion,
	}

	doc := etree.NewDocument()
	doc.SetRoot(response.Element())
	out, err := doc.WriteToBytes()
	if err != nil {
		panic(err)
	}
	return out, assertion
}

// TestGenerateValidSignedSAMLResponse is the positive control: a Response
// built purely via crewjam/saml's and goxmldsig's own legitimate
// construction/signing APIs must be accepted end-to-end by
// sp.ParseXMLResponse. If this fails, the structural understanding the fuzz
// target below rests on is wrong and nothing built on top of it can be
// trusted.
func TestGenerateValidSignedSAMLResponse(t *testing.T) {
	fx := newSAMLFixture()
	respBytes, _ := fx.buildSignedResponse("user@example.com")

	assertion, err := fx.sp.ParseXMLResponse(respBytes, []string{testRequestID}, fx.cur)
	if err != nil {
		t.Fatalf("positive control: valid signed Response was rejected: %v\n---xml---\n%s", err, respBytes)
	}
	if assertion.Subject.NameID.Value != "user@example.com" {
		t.Fatalf("wrong NameID round-tripped: %q", assertion.Subject.NameID.Value)
	}
}

// TestXSWDuplicateAssertionSameIDRejected is an adversarial-review
// demonstration, not just a hypothesis: it constructs a forged Assertion
// (attacker-controlled NameID/Attributes) sharing the SAME ID as a
// genuinely-signed Assertion, buries the genuine, byte-for-byte-unmodified
// signed Assertion (Signature included) inside the forged one's subtree, and
// confirms ParseXMLResponse rejects it -- i.e. that goxmldsig's
// reference-URI-to-root-ID matching (validate.go's findSignature/
// validateSignature, which never resolves the Reference URI to a specific
// element by ID -- it just checks whether root's own ID string matches, then
// canonicalizes+digests root's own (signature-stripped) subtree) is safe in
// practice because the digest check covers root's ENTIRE subtree, so
// attacker content anywhere in that subtree (including the wrapper around a
// reused genuine signature) changes the canonicalized bytes and breaks the
// digest.
func TestXSWDuplicateAssertionSameIDRejected(t *testing.T) {
	fx := newSAMLFixture()
	genuine := fx.buildSignedAssertion("victim@example.com")
	genuineEl := genuine.Element() // includes the real ds:Signature

	forged := &saml.Assertion{
		ID:           genuine.ID, // same ID as the genuine assertion's Reference URI target
		IssueInstant: fx.now,
		Version:      "2.0",
		Issuer:       saml.Issuer{Value: testIDPEntityID},
		Subject: &saml.Subject{
			NameID: &saml.NameID{
				Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
				Value:  "attacker@evil.example.com", // the payload we're trying to smuggle in
			},
			SubjectConfirmations: []saml.SubjectConfirmation{{
				Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &saml.SubjectConfirmationData{
					InResponseTo: testRequestID,
					NotOnOrAfter: fx.now.Add(time.Hour),
					Recipient:    testAcsURL,
				},
			}},
		},
		Conditions: &saml.Conditions{
			NotBefore:    fx.now.Add(-time.Minute),
			NotOnOrAfter: fx.now.Add(time.Hour),
			AudienceRestrictions: []saml.AudienceRestriction{{
				Audience: saml.Audience{Value: testSPEntityID},
			}},
		},
	}
	forgedEl := forged.Element()
	// Bury the entire genuine, unmodified, still-validly-signed assertion
	// inside a wrapper element nested within the forged assertion, plus (as
	// a direct child, to satisfy sp.validateSignature's own direct-child
	// presence gate) a copy of the genuine Signature element itself.
	wrapper := etree.NewElement("Wrapper")
	wrapper.AddChild(genuineEl.Copy())
	forgedEl.AddChild(wrapper)
	forgedEl.AddChild(genuine.Signature.Copy())

	response := &saml.Response{
		ID:           "response-" + randHex(),
		InResponseTo: testRequestID,
		IssueInstant: fx.now,
		Version:      "2.0",
		Destination:  testAcsURL,
		Issuer:       &saml.Issuer{Value: testIDPEntityID},
		Status: saml.Status{
			StatusCode: saml.StatusCode{Value: saml.StatusSuccess},
		},
	}
	responseEl := response.Element()
	responseEl.AddChild(forgedEl)

	doc := etree.NewDocument()
	doc.SetRoot(responseEl)
	out, err := doc.WriteToBytes()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}

	assertion, err := fx.sp.ParseXMLResponse(out, []string{testRequestID}, fx.cur)
	if err == nil {
		t.Fatalf("SECURITY: forged assertion (NameID=%q) with a buried genuine signature was ACCEPTED", assertion.Subject.NameID.Value)
	}
	if ire, ok := err.(*saml.InvalidResponseError); ok {
		t.Logf("forged assertion correctly rejected: %v (private: %v)", err, ire.PrivateErr)
	} else {
		t.Logf("forged assertion correctly rejected: %v", err)
	}
}
