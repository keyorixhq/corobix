package samlwrap

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	csaml "github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

const (
	nsProto    = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsAssert   = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsDsig     = "http://www.w3.org/2000/09/xmldsig#"
	idpEntity  = "https://idp.example/entity"
	spEntity   = "https://sp.example/saml/metadata"
	acsURL     = "https://sp.example/saml/acs"
	emailAttr  = "mail"
	groupAttr  = "eduPersonAffiliation"
	evilMarker = "evil-wrap"
)

// fixture is the IdP signing key plus a service provider configured the way
// Keyorix configures crewjam/saml (internal/saml/provider.go NewProvider:
// AllowIDPInitiated, and ValidateAudienceRestriction requiring a matching
// AudienceRestriction). Keyorix's extra shape checks (strictAssertionShape,
// epilogue check) are NOT reproduced: a finding here is a finding against the
// library plus its audience hook, and its reachability in Keyorix is a
// separate step (README, "From a candidate to Keyorix").
type fixture struct {
	ks   dsig.X509KeyStore
	cert *x509.Certificate
	sp   *csaml.ServiceProvider
	now  time.Time
}

var fx = sync.OnceValue(newFixture)

func newFixture() *fixture {
	now := time.Now().UTC().Truncate(time.Second)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "saml-wrapping-idp"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	must(err)
	ks := dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv})

	md := fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing"><KeyInfo xmlns="%s"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>`, idpEntity, nsDsig, base64.StdEncoding.EncodeToString(der))
	var ed csaml.EntityDescriptor
	must(xml.Unmarshal([]byte(md), &ed))

	acs, err := url.Parse(acsURL)
	must(err)
	meta, err := url.Parse(spEntity)
	must(err)
	sp := &csaml.ServiceProvider{
		EntityID: spEntity, MetadataURL: *meta, AcsURL: *acs, IDPMetadata: &ed,
		AllowIDPInitiated: true,
	}
	sp.ValidateAudienceRestriction = func(a *csaml.Assertion) error {
		if a == nil || a.Conditions == nil || len(a.Conditions.AudienceRestrictions) == 0 {
			return errors.New("no AudienceRestriction")
		}
		for _, ar := range a.Conditions.AudienceRestrictions {
			if ar.Audience.Value == spEntity {
				return nil
			}
		}
		return errors.New("audience mismatch")
	}
	// Freeze both clocks at issue time so a long fuzz run does not age out the
	// 90 s IssueInstant window or the certificate.
	csaml.TimeNow = func() time.Time { return now }
	csaml.Clock = dsig.NewFakeClockAt(now)
	cert, err := x509.ParseCertificate(der)
	must(err)
	return &fixture{ks: ks, cert: cert, sp: sp, now: now}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// postResponse builds the HTTP-POST binding request Keyorix passes to
// ServiceProvider.ParseResponse.
func postResponse(doc []byte) *http.Request {
	body := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(doc)}}.Encode()
	r := httptest.NewRequest(http.MethodPost, acsURL, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		panic(err)
	}
	return r
}

// ident is the identity a relying party acts on: who, with which attributes
// and for which audience and validity window, from which assertion.
type ident struct {
	AssertionID string
	NameID      string
	Attrs       map[string]string // attribute name -> values joined with "|"
	Audience    string
	NotAfter    string
}

func (i ident) String() string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "id=%q name=%q aud=%q notafter=%q attrs=", i.AssertionID, i.NameID, i.Audience, i.NotAfter)
	for _, k := range []string{emailAttr, groupAttr} {
		fmt.Fprintf(&b, "%s=%q;", k, i.Attrs[k])
	}
	return b.String()
}

func identOf(a *csaml.Assertion) ident {
	i := ident{AssertionID: a.ID, Attrs: map[string]string{}}
	if a.Subject != nil && a.Subject.NameID != nil {
		i.NameID = a.Subject.NameID.Value
	}
	if a.Conditions != nil {
		for _, ar := range a.Conditions.AudienceRestrictions {
			i.Audience += ar.Audience.Value + ","
		}
		i.NotAfter = a.Conditions.NotOnOrAfter.UTC().Format(time.RFC3339)
	}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			var vs []string
			for _, v := range at.Values {
				vs = append(vs, v.Value)
			}
			i.Attrs[at.Name] = strings.Join(vs, "|")
		}
	}
	return i
}

// verifier turns a candidate document into the identity the relying party
// would act on. ok is false when the document is rejected.
type verifier func(doc []byte) (id ident, ok bool)

// realVerifier is the production route: ServiceProvider.ParseResponse on the
// HTTP-POST binding request, the call Keyorix makes. A panic inside the
// library is a finding in its own right and propagates.
func realVerifier(doc []byte) (ident, bool) {
	a, err := fx().sp.ParseResponse(postResponse(doc), nil)
	if err != nil || a == nil {
		return ident{}, false
	}
	return identOf(a), true
}

func reparse(el *etree.Element) *etree.Element {
	d := etree.NewDocument()
	d.SetRoot(el.Copy())
	b, err := d.WriteToBytes()
	must(err)
	d2 := etree.NewDocument()
	must(d2.ReadFromBytes(b))
	return d2.Root()
}
