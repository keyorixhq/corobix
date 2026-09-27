// Standalone fuzz harness for the third-party libraries keyorix hands
// UNTRUSTED bytes with no keyorix-side filter in front (the library is the
// front line). Versions pinned to keyorix go.mod. Mirrors the pkcs7 rig.
package libsfuzz

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"io"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/go-webauthn/webauthn/protocol"
	xasn1 "github.com/go-webauthn/x/encoding/asn1"
	"github.com/golang-jwt/jwt/v5"
	xrv "github.com/mattermost/xml-roundtrip-validator"
)

// ---- go-webauthn: browser attestation/assertion (unauth ceremony endpoints)
func FuzzWebAuthnCredentialResponse(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"id":"x","rawId":"eA","type":"public-key","response":{"clientDataJSON":"eyJ0IjoxfQ","attestationObject":"oA"}}`))
	f.Add([]byte(`{"id":"x","rawId":"eA","type":"public-key","response":{"clientDataJSON":"eyJ0IjoxfQ","authenticatorData":"oA","signature":"oA"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = protocol.ParseCredentialCreationResponseBytes(data)
		_, _ = protocol.ParseCredentialRequestResponseBytes(data)
	})
}

// ---- golang-jwt/jwt/v5: id_token parse+verify, keyorix sso.go hardening
var jwtParser = jwt.NewParser(
	jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}),
	jwt.WithExpirationRequired(),
)

func FuzzJWTParseIDToken(f *testing.F) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	keyfn := func(tok *jwt.Token) (interface{}, error) { return &key.PublicKey, nil }
	f.Add("")
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.")
	f.Fuzz(func(t *testing.T, raw string) {
		var claims jwt.MapClaims
		_, _ = jwtParser.ParseWithClaims(raw, &claims, keyfn)
	})
}

// ---- crewjam/saml: ParseXMLResponse (raw XML -> xrv -> dsig -> assertion)
func newTestSP() *saml.ServiceProvider {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	idp := saml.IDPSSODescriptor{}
	idp.KeyDescriptors = []saml.KeyDescriptor{{
		Use: "signing",
		KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
			X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(der)}},
		}},
	}}
	return &saml.ServiceProvider{
		EntityID:    "https://sp.example.com/saml/metadata",
		AcsURL:      url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/acs"},
		MetadataURL: url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/metadata"},
		IDPMetadata: &saml.EntityDescriptor{
			EntityID:          "https://idp.example.com/metadata",
			IDPSSODescriptors: []saml.IDPSSODescriptor{idp},
		},
	}
}

func FuzzSAMLParseXMLResponse(f *testing.F) {
	sp := newTestSP()
	cur := url.URL{Scheme: "https", Host: "sp.example.com", Path: "/saml/acs"}
	f.Add([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"></samlp:Response>`))
	f.Add([]byte(`<Response/>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = sp.ParseXMLResponse(data, []string{"id-1"}, cur)
	})
}

// ---- beevik/etree: raw XML parser under SAML/goxmldsig. Unfuzzed upstream
// (Scorecard 0) yet it takes attacker XML directly. keyorix uses it in ~54 files.
func FuzzEtreeParse(f *testing.F) {
	f.Add([]byte(`<a><b>c</b></a>`))
	f.Add([]byte(`<?xml version="1.0"?><r x="1"><c/></r>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		doc := etree.NewDocument()
		_ = doc.ReadFromBytes(data)
	})
}

// ---- go-webauthn/x/encoding/asn1: custom ASN.1 decoder (module go-webauthn/x
// is unfuzzed, Scorecard 0). A ber2der-analogue: parses attacker attestation /
// ECDSA-signature bytes. Fuzz the SEQUENCE{INTEGER,INTEGER} (r,s) shape it uses.
type ecdsaSig struct{ R, S *big.Int }

func FuzzWebAuthnXASN1(f *testing.F) {
	f.Add([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01})
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		var s ecdsaSig
		_, _ = xasn1.Unmarshal(data, &s)
	})
}

// ---- mattermost/xml-roundtrip-validator (xrv): "testing the tester".
//
// xrv's entire mechanism (validator.go) is a RawToken()-based SELF-
// consistency check: decode one token, re-encode it, re-decode the result,
// and reject if the two disagree. That's the fix for CVE-2020-29509/29510/
// 29511 -- all about a token MUTATING under a second pass through
// encoding/xml's own Encoder/Decoder. It never resolves namespace prefixes
// to URIs (RawToken() deliberately doesn't), and it never checks whether two
// REAL, independent consumers of one ACCEPTED document agree on what any
// element or attribute's namespace actually IS.
//
// crewjam/saml (the real caller -- directly, and via keyorix's
// internal/saml/provider.go's own xrv.Validate call in parseIDPMetadata) has
// exactly that two-consumer shape on every accepted document:
//   - Signature verification and c14n walk an etree DOM built from
//     RawToken() (etree.go's Element.readFrom): raw prefix strings, resolved
//     to a URI on demand by walking ancestor xmlns attributes
//     (Element.NamespaceURI / Attr.NamespaceURI).
//   - Field extraction re-serializes the verified element with etree's own
//     elementToBytes() (service_provider.go:1812 -- re-injects a synthetic
//     xmlns:PREFIX for every ELEMENT-level namespace etree resolved, but
//     never for attributes) and re-parses with xml.Unmarshal, which uses
//     Go's own eager Token()-based translate() -- a separate resolution
//     pass with its own scope stack and its own hardcoded special case
//     (encoding/xml/xml.go: n.Space=="xml" -> the literal URL
//     http://www.w3.org/XML/1998/namespace, independent of any xmlns:xml
//     declaration) that etree has no equivalent for.
//
// This target fuzzes for documents xrv ACCEPTS where etree's own namespace
// resolution and encoding/xml's Token()-based resolution disagree about some
// element or attribute's namespace -- i.e. where xrv's ACCEPT verdict does
// NOT imply the two real consumers of the same bytes see the same document.
//
// Manually confirmed instance (see the campaign report for the standalone
// probe): `<Root xml:lang="en"/>`, no xmlns:xml declaration (legal -- "xml"
// is permanently pre-bound per the XML spec). xrv.Validate accepts it.
// etree's Attr.NamespaceURI() for "xml" returns "" (no ancestor ever
// declared xmlns:xml). encoding/xml's Token()/xml.Unmarshal resolves the
// same attribute to http://www.w3.org/XML/1998/namespace unconditionally.
// The only real call site that binds an xml:-namespaced field
// (crewjam/saml's LocalizedName.Lang, metadata.go:167/175, used for
// OrganizationName/ServiceName/mdui:DisplayName) is descriptive IdP
// metadata, not a security decision -- so this specific instance has no
// demonstrated exploit, but the gap in xrv's coverage model producing it is
// real and this fuzz target generalizes the search for other instances.
type xrvAttrNode struct {
	Local, NS, Value string
}

type xrvElemNode struct {
	Local, NS string
	Attrs     []xrvAttrNode
}

// isNSDecl reports whether (space, local) names an xmlns or xmlns:* namespace
// declaration attribute -- these are never namespace-resolved by either
// consumer (both keep them literal), so they're excluded from the compared
// node lists rather than treated as a name to resolve.
func isNSDecl(space, local string) bool {
	return space == "xmlns" || (space == "" && local == "xmlns")
}

func etreeAttrNodes(el *etree.Element) []xrvAttrNode {
	var out []xrvAttrNode
	for i := range el.Attr {
		a := &el.Attr[i]
		if isNSDecl(a.Space, a.Key) {
			continue
		}
		out = append(out, xrvAttrNode{Local: a.Key, NS: a.NamespaceURI(), Value: a.Value})
	}
	return out
}

func walkEtreeNodes(el *etree.Element, out *[]xrvElemNode) {
	*out = append(*out, xrvElemNode{Local: el.Tag, NS: el.NamespaceURI(), Attrs: etreeAttrNodes(el)})
	for _, c := range el.ChildElements() {
		walkEtreeNodes(c, out)
	}
}

func tokenAttrNodes(attrs []xml.Attr) []xrvAttrNode {
	var out []xrvAttrNode
	for _, a := range attrs {
		if isNSDecl(a.Name.Space, a.Name.Local) {
			continue
		}
		out = append(out, xrvAttrNode{Local: a.Name.Local, NS: a.Name.Space, Value: a.Value})
	}
	return out
}

// walkTokenNodes decodes data with the namespace-resolving Token() call
// (unlike RawToken(), which both xrv and etree use) -- the same resolution
// mode xml.Unmarshal uses internally, and so the same mode crewjam/saml's
// unmarshalElement() drives on the re-serialized, signature-verified
// element. Returns ok=false if the stream errors before EOF (a hard decode
// failure here just means this input can't feed this particular oracle --
// not itself a finding, since xrv's job was never to guarantee Token()-mode
// decodability).
func walkTokenNodes(data []byte) (out []xrvElemNode, ok bool) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return out, true
			}
			return nil, false
		}
		if se, isStart := tok.(xml.StartElement); isStart {
			out = append(out, xrvElemNode{Local: se.Name.Local, NS: se.Name.Space, Attrs: tokenAttrNodes(se.Attr)})
		}
	}
}

// walkRawTokenNodes decodes with RawToken() -- the same call both xrv and
// etree use -- keeping the literal, unresolved prefix text in NS. Used only
// to classify a divergence found by the oracle above, never as part of the
// oracle itself: it tells us WHICH raw prefix was in play at a mismatching
// node, so a mismatch can be filed under an already-understood root cause
// instead of re-discovering it on every run.
func walkRawTokenNodes(data []byte) (out []xrvElemNode, ok bool) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.RawToken()
		if err != nil {
			if err == io.EOF {
				return out, true
			}
			return nil, false
		}
		if se, isStart := tok.(xml.StartElement); isStart {
			var attrs []xrvAttrNode
			for _, a := range se.Attr {
				if isNSDecl(a.Name.Space, a.Name.Local) {
					continue
				}
				attrs = append(attrs, xrvAttrNode{Local: a.Name.Local, NS: a.Name.Space, Value: a.Value})
			}
			out = append(out, xrvElemNode{Local: se.Name.Local, NS: se.Name.Space, Attrs: attrs})
		}
	}
}

// isKnownDivergenceClass reports whether a single (etree, token) namespace
// mismatch is one of the two root causes already established by manual
// analysis (see the doc comment on FuzzXRVAcceptImpliesConsumerAgreement),
// given the RAW (unresolved) prefix text that produced it:
//
//  1. The "xml" prefix: permanently pre-bound per the XML spec: Go's
//     encoding/xml Token()-mode translate() hardcodes it to
//     http://www.w3.org/XML/1998/namespace regardless of any xmlns:xml
//     declaration; etree has no equivalent and resolves purely from
//     declarations found by an ancestor walk.
//  2. An undeclared, non-"xml" prefix: Go's Token()-mode leaves the prefix
//     text untranslated (neither an error nor a real URI) when no xmlns:
//     declaration binds it; etree reports "" (no namespace) for the same
//     undeclared prefix. Both tolerate the (spec-invalid) undeclared prefix
//     without erroring; they simply disagree on how to describe "no real
//     binding exists" for it.
//
// A mismatch that fits neither pattern is new and gets reported.
func isKnownDivergenceClass(rawPrefix, etreeNS, tokenNS string) bool {
	if rawPrefix == "xml" {
		return true
	}
	return rawPrefix != "" && tokenNS == rawPrefix && etreeNS == ""
}

// isKnownAttrCountDivergence is a THIRD root cause, found by real fuzzing
// (not manual analysis) within the first couple of seconds of running
// FuzzXRVAcceptImpliesConsumerAgreement: a repeated attribute name (e.g.
// `<Root A:0="" A:0=""></Root>`). xrv's own test suite explicitly documents
// duplicate attribute/xmlns names as "valid" (TestValidXML:
// `<Root xmlns="..1" xmlns="..2">`) -- correctly, for ITS purpose: RawToken()
// preserves every duplicate as a separate xml.Attr, and re-encoding a single
// already-decoded token doesn't touch that (the round trip stays stable).
// But etree's OWN default read path (etree.go readFrom, len(t.Attr) < 2
// check) actively CONSOLIDATES duplicates when there are 2 or more attrs on
// an element, silently keeping only the LAST value -- while a plain Token()
// walk (and, relevantly, xml.Unmarshal, since it decodes the same way)
// preserves every one. So for a document xrv explicitly certifies as
// "valid" (stable), etree and a namespace-aware consumer of the same bytes
// can end up looking at a different NUMBER of attributes for the same
// element -- another instance of "xrv's ACCEPT doesn't imply two real
// consumers agree on what the document says," just via attribute-count
// bookkeeping instead of namespace resolution.
func isKnownAttrCountDivergence(rawSeq []xrvElemNode, i, etreeCount, tokenCount int) bool {
	if rawSeq == nil || i >= len(rawSeq) {
		return false
	}
	raw := rawSeq[i].Attrs
	if len(raw) != tokenCount {
		return false // token preserves every raw attr; if it didn't here, this isn't that class
	}
	distinct := map[xrvAttrNode]bool{}
	for _, a := range raw {
		distinct[xrvAttrNode{Local: a.Local, NS: a.NS}] = true
	}
	return len(distinct) == etreeCount
}

func xrvNamespaceSeeds() [][]byte {
	return [][]byte{
		// xrv's own "valid" corpus (validator_test.go TestValidXML) --
		// baseline: xrv must accept these, and etree/Token() should agree.
		[]byte(`<Root></Root>`),
		[]byte(`<x:Root></x:Root>`),
		[]byte(`<x:Root xmlns:x="http://example.com/"></x:Root>`),
		[]byte(`<x:Root xmlns="http://example.com/"></x:Root>`),
		[]byte(`<Root xmlns="http://example.com/1" xmlns="http://example.com/2"></Root>`),
		[]byte(`<Root xmlns="http://example.com/1" x:attr="y"/>`),
		[]byte(`<x:Root xmlns="http://example.com/1" x:attr="y" x:attr2="z"/>`),
		[]byte(`<x:Root xmlns:x="http://example.com/"><Element xmlns:x="http://example.com/"/></x:Root>`),
		// the confirmed xml: prefix divergence, several shapes.
		[]byte(`<Root xml:lang="en"></Root>`),
		[]byte(`<Root xml:id="foo"></Root>`),
		[]byte(`<Root xml:space="preserve"></Root>`),
		[]byte(`<Root xml:base="http://example.com/"></Root>`),
		[]byte(`<Root xmlns:xml="http://www.w3.org/XML/1998/namespace" xml:lang="en"></Root>`),
		[]byte(`<Root xmlns:xml="http://attacker.example/wrong" xml:lang="en"></Root>`),
		[]byte(`<xml:Root></xml:Root>`),
		[]byte(`<Root><Child xml:lang="en"><xml:Grandchild/></Child></Root>`),
		// nested prefix reuse with a DIFFERENT URI at a deeper scope, where the
		// reused element does NOT collide with the reserialization root's own
		// prefix -- self-heals because the inner element keeps its own
		// original declaration. Kept in the fuzz corpus (passes both
		// oracles); the ROOT-colliding variant that does NOT self-heal is
		// TestXRVElementToBytesRootPrefixCollisionUncaught below, kept out of
		// the seed corpus deliberately (see that test's doc comment).
		[]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><Evil xmlns:saml="http://attacker.example/#"><saml:Subject/></Evil></saml:Assertion></samlp:Response>`),
		// realistic SAML-shaped metadata carrying xml:lang, mirroring real
		// IdP metadata (crewjam testdata) -- must accept and agree.
		[]byte(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/metadata"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:Organization><md:OrganizationName xml:lang="en">Example</md:OrganizationName></md:Organization></md:IDPSSODescriptor></md:EntityDescriptor>`),
		// CDATA / comment / PI edge cases near element boundaries.
		[]byte(`<Root><![CDATA[x]]><!-- c --><?pi data?></Root>`),
		[]byte(`<?xml version="1.0" encoding="UTF-8"?><Root xmlns:a="urn:a" xmlns:b="urn:a"><a:X/><b:X/></Root>`),
	}
}

func FuzzXRVAcceptImpliesConsumerAgreement(f *testing.F) {
	for _, seed := range xrvNamespaceSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := xrv.Validate(bytes.NewReader(data)); err != nil {
			return // xrv rejected outright; nothing for this oracle to check
		}

		doc := etree.NewDocument()
		if err := doc.ReadFromBytes(data); err != nil {
			return // etree itself can't parse xrv-accepted bytes: a separate,
			// less alarming class (over-permissive accept vs. a downstream
			// hard failure, not a silent disagreement) -- not this oracle
		}
		root := doc.Root()
		if root == nil {
			return
		}
		var etreeSeq []xrvElemNode
		walkEtreeNodes(root, &etreeSeq)

		tokSeq, ok := walkTokenNodes(data)
		if !ok {
			return // Token()-mode decode failed on xrv/etree-accepted bytes:
			// also a separate class, not this oracle
		}

		rawSeq, ok := walkRawTokenNodes(data)
		if !ok || len(rawSeq) != len(etreeSeq) {
			// Shouldn't happen (etree itself decodes via RawToken()), but if the
			// raw walk can't be aligned, we can't classify -- fall through to
			// comparing etree/token directly without classification below by
			// treating every raw prefix as unknown ("").
			rawSeq = nil
		}
		rawAt := func(i int) string {
			if rawSeq == nil {
				return ""
			}
			return rawSeq[i].NS
		}
		rawAttrAt := func(i, j int) string {
			if rawSeq == nil || j >= len(rawSeq[i].Attrs) {
				return ""
			}
			return rawSeq[i].Attrs[j].NS
		}

		if len(etreeSeq) != len(tokSeq) {
			// A FOURTH root cause, also found by real fuzzing (~3s in): more
			// than one top-level element, e.g. `<A/><A/>` -- not well-formed
			// XML (exactly one root is required), but xrv's RawToken()-based
			// self-consistency check has no notion of "root count" at all, so
			// it ACCEPTS it. etree.Document has exactly one Root(); a second
			// top-level element is silently dropped from the tree this oracle
			// walks. A raw Token()/RawToken() stream has no such limit and
			// happily returns every one. This is the SAME defect class
			// documented in keyorix's own internal/saml/provider.go
			// (validatePostedResponseHasNoEpilogue's doc comment: "FuzzParseResponse
			// found that appending arbitrary bytes to an already-signed, valid
			// response is still accepted [...] because xrv checks that each
			// XML token round-trips [...] not [that] the document has a
			// single root") -- confirming via a different mechanism (etree,
			// not just token-counting) that the SAME gap reaches
			// parseIDPMetadata (provider.go:332), which has no equivalent
			// epilogue/multi-root guard, and crewjam/saml's other four
			// internal xrv.Validate call sites (SOAP artifact response,
			// decrypted assertion, SLO response/LogoutRequest --
			// service_provider.go:838/950/1145/1653/1698), none of which have
			// one either.
			if len(tokSeq) > len(etreeSeq) {
				matches := true
				for i := range etreeSeq {
					if etreeSeq[i].Local != tokSeq[i].Local || etreeSeq[i].NS != tokSeq[i].NS {
						matches = false
						break
					}
				}
				if matches {
					return // known: trailing top-level element(s) beyond etree's single root
				}
			}
			t.Fatalf("xrv ACCEPTED but etree/Token() element counts diverge (NEW divergence class): etree=%d token=%d data=%q", len(etreeSeq), len(tokSeq), data)
		}
		for i := range etreeSeq {
			if etreeSeq[i].Local != tokSeq[i].Local || etreeSeq[i].NS != tokSeq[i].NS {
				if !isKnownDivergenceClass(rawAt(i), etreeSeq[i].NS, tokSeq[i].NS) {
					t.Fatalf("xrv ACCEPTED but etree/Token() disagree on element %d identity (NEW divergence class): etree=%+v token=%+v rawPrefix=%q data=%q", i, etreeSeq[i], tokSeq[i], rawAt(i), data)
				}
			}
			if len(etreeSeq[i].Attrs) != len(tokSeq[i].Attrs) {
				if !isKnownAttrCountDivergence(rawSeq, i, len(etreeSeq[i].Attrs), len(tokSeq[i].Attrs)) {
					t.Fatalf("xrv ACCEPTED but etree/Token() attribute counts diverge on element %d (%s) (NEW divergence class): etree=%d token=%d data=%q", i, etreeSeq[i].Local, len(etreeSeq[i].Attrs), len(tokSeq[i].Attrs), data)
				}
				continue // counts differ (duplicate-name consolidation): per-index
				// comparison below isn't meaningful once the two lists have
				// different lengths for a KNOWN reason
			}
			for j := range etreeSeq[i].Attrs {
				ea, ta := etreeSeq[i].Attrs[j], tokSeq[i].Attrs[j]
				if ea.Local != ta.Local || ea.NS != ta.NS {
					if !isKnownDivergenceClass(rawAttrAt(i, j), ea.NS, ta.NS) {
						t.Fatalf("xrv ACCEPTED but etree/Token() disagree on attribute %d of element %d (%s) (NEW divergence class): etree=%+v token=%+v rawPrefix=%q data=%q", j, i, etreeSeq[i].Local, ea, ta, rawAttrAt(i, j), data)
					}
				}
			}
		}
	})
}

// FuzzXRVUnmarshalElementRoundtrip reproduces crewjam/saml's ACTUAL pattern
// (service_provider.go:1830, unmarshalElement -- called on the
// signature-verified element to extract Go struct fields, immediately after
// xrv.Validate accepted the original bytes and etree parsed them) as
// faithfully as reasonably possible outside that private package:
// elementToBytes()'s exact re-injection logic (a synthetic xmlns:PREFIX for
// every element-level namespace, using el.Copy() so the original tree is
// untouched), then xml.Unmarshal on the result.
//
// The self-checking invariant: unmarshalling the ROOT element's own
// (Local, NS) after the detach-and-reinject round trip must still match what
// etree resolved directly on the ORIGINAL (attached) tree. If it doesn't,
// the detached copy's re-injected namespace declarations resolved the root
// differently than the live document did -- exactly the shape of confusion
// this whole call chain exists to avoid.
func elementToBytesLike(el *etree.Element) ([]byte, error) {
	namespaces := map[string]string{}
	for _, childEl := range el.FindElements("//*") {
		if ns := childEl.NamespaceURI(); ns != "" {
			namespaces[childEl.Space] = ns
		}
	}
	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())
	for space, uri := range namespaces {
		if space == "" {
			doc.Root().CreateAttr("xmlns", uri)
		} else {
			doc.Root().CreateAttr("xmlns:"+space, uri)
		}
	}
	return doc.WriteToBytes()
}

// NOT YET STABLE UNDER `-fuzz`: isKnownDivergenceClass's two recognized
// patterns (the hardcoded "xml" prefix, and an undeclared prefix left as
// literal text by Token()-mode) don't cover every shape of the confirmed
// elementToBytes prefix-reuse collision this target exists to find --
// re-fuzzing live re-discovers a variant within seconds (confirmed
// independently: a fresh 30s run found index-1 element NS diverging with
// rawPrefix="saml", tokenNS="0", which isKnownDivergenceClass's
// `tokenNS == rawPrefix` check does not match). The mechanism itself is
// already deterministically pinned by TestXRVElementToBytesRootPrefixCollisionUncaught
// and TestXRVUnmarshalElementIssuerFieldSilentlyDrops below -- this target's
// remaining value is exploratory (finding further variants), not a stable
// regression gate; don't run `-fuzz` on it for an extended period expecting
// a clean pass, and don't be surprised when it halts quickly.
func FuzzXRVUnmarshalElementRoundtrip(f *testing.F) {
	for _, seed := range xrvNamespaceSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := xrv.Validate(bytes.NewReader(data)); err != nil {
			return
		}
		doc := etree.NewDocument()
		if err := doc.ReadFromBytes(data); err != nil {
			return
		}
		root := doc.Root()
		if root == nil {
			return
		}
		wantLocal, wantNS := root.Tag, root.NamespaceURI()

		reserialized, err := elementToBytesLike(root)
		if err != nil {
			return // elementToBytes itself can fail (e.g. WriteTo errors); not this oracle
		}

		var got struct {
			XMLName xml.Name
		}
		if err := xml.Unmarshal(reserialized, &got); err != nil {
			return // xml.Unmarshal failing on etree's own reserialization is a
			// separate class (over-permissive accept feeding a re-serialization
			// the real Unmarshal step can't parse), not this oracle
		}

		if got.XMLName.Local != wantLocal || got.XMLName.Space != wantNS {
			if !isKnownDivergenceClass(root.Space, wantNS, got.XMLName.Space) {
				t.Fatalf("xrv ACCEPTED; unmarshalElement-style roundtrip changed the ROOT element identity (NEW divergence class): etree(original)=%s/%s xml.Unmarshal(reserialized)=%s/%s rawPrefix=%q data=%q reserialized=%q",
					wantNS, wantLocal, got.XMLName.Space, got.XMLName.Local, root.Space, data, reserialized)
			}
		}

		// The root's own identity surviving isn't the whole story: elementToBytes
		// re-injects exactly ONE xmlns:PREFIX per raw prefix string (a Go map,
		// last-write-wins across every descendant using that prefix -- see
		// service_provider.go:1812-1819). A NESTED element/attribute reusing an
		// ancestor's prefix for a *different* URI doesn't just corrupt itself:
		// it corrupts every element sharing that prefix ANYWHERE in the detached
		// copy, including ones far away from the collision that etree itself
		// resolved correctly (via ancestor walk on the ORIGINAL, attached tree).
		// This is the general form of the confirmed ds:/samlp:/saml: prefix
		// collision below -- compare the FULL node sequence, not just the root.
		var etreeSeq []xrvElemNode
		walkEtreeNodes(root, &etreeSeq)
		reserializedTokSeq, ok := walkTokenNodes(reserialized)
		if !ok {
			return
		}
		rawSeq, okRaw := walkRawTokenNodes(data)
		if !okRaw || len(rawSeq) != len(etreeSeq) || len(reserializedTokSeq) != len(etreeSeq) {
			return // can't align sequences for classification; the root-identity
			// check above already covers the one alignment-independent case
		}
		for i := range etreeSeq {
			if etreeSeq[i].Local != reserializedTokSeq[i].Local || etreeSeq[i].NS != reserializedTokSeq[i].NS {
				if !isKnownDivergenceClass(rawSeq[i].NS, etreeSeq[i].NS, reserializedTokSeq[i].NS) {
					t.Fatalf("xrv ACCEPTED; unmarshalElement-style roundtrip changed a NESTED element's resolved namespace (prefix-collision-under-reinjection): index=%d etree(original,attached)=%+v xml.Unmarshal-mode(reserialized)=%+v rawPrefix=%q data=%q reserialized=%q",
						i, etreeSeq[i], reserializedTokSeq[i], rawSeq[i].NS, data, reserialized)
				}
			}
		}
	})
}

// TestXRVElementToBytesRootPrefixCollisionUncaught pins a CONFIRMED finding
// found by the fuzz target above (via its seed corpus, before any random
// mutation was needed): xrv.Validate provides NO protection against a
// namespace-prefix collision introduced by crewjam/saml's own
// elementToBytes() (service_provider.go:1812) when the element being
// re-serialized (the exact one unmarshalElement() is called with -- i.e. the
// Response or Assertion root itself) ALREADY carries a declaration for the
// same prefix some inner, attacker-reachable element also uses for a
// different URI.
//
// elementToBytes() collects "one URI per raw prefix string" into a Go map by
// walking every descendant (el.FindElements("//*")), then re-injects that
// single value onto the COPIED root via CreateAttr. CreateAttr overwrites an
// attribute that already exists on the same element (it does not create a
// duplicate) -- so if the root already declares xmlns:ds (as it will for
// anything actually shaped like a ds:Signature-bearing element), the
// re-injection loop's last-write-wins result for that SAME prefix silently
// REPLACES the root's own correct declaration in the reserialized copy.
//
// This is deliberately excluded from the fuzz seed corpus above (a
// permanently-failing seed would stop the native Go fuzzer from ever running
// a single mutation): this test is the seed's replacement, kept as an
// explicit, always-run regression pin instead of a corpus entry.
//
// Downstream consequence, demonstrated concretely: this is not merely a root
// XMLName mismatch (crewjam's Response/Assertion structs use a
// namespace-qualified `xml:"NS Local"` tag on XMLName, so encoding/xml's
// Unmarshal errors out -- fails CLOSED -- if the ROOT's own prefix is what
// gets corrupted, see TestXRVUnmarshalElementIssuerFieldSilentlyDrops for
// the sibling case that does NOT fail closed). What this test demonstrates
// is the underlying mechanism that produces both: xrv's ACCEPT verdict says
// nothing about it either way.
func TestXRVElementToBytesRootPrefixCollisionUncaught(t *testing.T) {
	data := []byte(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><Wrapped xmlns:ds="http://attacker.example/fake#"><ds:Object/></Wrapped></ds:SignedInfo></ds:Signature>`)

	if err := xrv.Validate(bytes.NewReader(data)); err != nil {
		t.Fatalf("expected xrv to ACCEPT this document (that's the point of the finding), got: %v", err)
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(data); err != nil {
		t.Fatalf("etree.ReadFromBytes: %v", err)
	}
	root := doc.Root()
	const correctURI = "http://www.w3.org/2000/09/xmldsig#"
	if got := root.NamespaceURI(); got != correctURI {
		t.Fatalf("etree resolved the ORIGINAL, attached root incorrectly: got %q want %q", got, correctURI)
	}

	reserialized, err := elementToBytesLike(root)
	if err != nil {
		t.Fatalf("elementToBytesLike: %v", err)
	}
	var got struct {
		XMLName xml.Name
	}
	if err := xml.Unmarshal(reserialized, &got); err != nil {
		t.Fatalf("xml.Unmarshal(reserialized): %v", err)
	}

	// This IS the finding: the re-serialized root now resolves to the
	// attacker's namespace, not the correct one etree reported on the live
	// tree -- confirming elementToBytes()'s re-injection silently replaced a
	// pre-existing, correct declaration.
	const attackerURI = "http://attacker.example/fake#"
	if got.XMLName.Space != attackerURI {
		t.Fatalf("expected the confirmed collision (root resolves to attacker URI %q) but got %q -- if this now fails, either etree or crewjam/saml changed elementToBytes()'s re-injection behavior and this finding may be stale",
			attackerURI, got.XMLName.Space)
	}
}

// TestXRVUnmarshalElementIssuerFieldSilentlyDrops demonstrates the
// SAML-relevant consequence of the same mechanism one level down: a prefix
// collision that does NOT touch the re-serialization root's own prefix
// doesn't error -- because encoding/xml's Unmarshal simply leaves a
// non-matching OPTIONAL nested field (e.g. `Issuer *Issuer`) as nil rather
// than failing the whole document, exactly like Go's documented behavior for
// any unmatched element. crewjam/saml's own parseResponse gates its Issuer
// check behind a nil check:
//
//	if response.Issuer != nil && response.Issuer.Value != sp.IDPMetadata.EntityID {
//		return nil, fmt.Errorf(...)
//	}
//
// -- so an Issuer field that silently becomes nil skips that check rather
// than failing it. This test reproduces the exact shape (root prefix
// "samlp" untouched so the outer XMLName still binds; "saml" prefix
// re-declared by an attacker-controlled sibling so the map's last-write-wins
// entry for "saml" is wrong) with a minimal stand-in for crewjam's own
// Response/Issuer structs (field tags copied verbatim from
// crewjam/saml@v0.5.1 schema.go).
//
// This demonstrates the MECHANISM end-to-end, not a live authentication
// bypass: turning this into an actual bypass would additionally require
// confirming a validly-signed SAMLResponse's signature verification (a
// separate code path, over canonicalized XML referenced by element ID) still
// succeeds with the colliding element present, and that no OTHER check in
// parseResponse independently catches the forged/missing Issuer. Neither is
// verified here -- see the campaign report's findings section.
type xrvTestIssuer struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Value   string   `xml:",chardata"`
}

type xrvTestResponse struct {
	XMLName xml.Name       `xml:"urn:oasis:names:tc:SAML:2.0:protocol Response"`
	ID      string         `xml:",attr"`
	Issuer  *xrvTestIssuer `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
}

func TestXRVUnmarshalElementIssuerFieldSilentlyDrops(t *testing.T) {
	// "saml" is declared exactly ONCE, on the root -- the realistic shape for
	// real IdP responses (declare every needed prefix once, at the top).
	// saml:Issuer has NO declaration of its own: it inherits "saml" from the
	// root, so it's vulnerable to whatever elementToBytes() re-injects there.
	// Evil is the attacker-controlled sibling that redeclares "saml" to a
	// different URI, visited AFTER Issuer in document order, so it wins the
	// map's last-write-wins collision and its (wrong) value gets re-injected
	// onto the root in place of the root's own original, correct one.
	data := []byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="x"><saml:Issuer>https://real-idp.example.com/metadata</saml:Issuer><Evil xmlns:saml="http://attacker.example/#"><saml:Marker/></Evil></samlp:Response>`)

	if err := xrv.Validate(bytes.NewReader(data)); err != nil {
		t.Fatalf("expected xrv to ACCEPT this document, got: %v", err)
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(data); err != nil {
		t.Fatalf("etree.ReadFromBytes: %v", err)
	}
	root := doc.Root()

	reserialized, err := elementToBytesLike(root)
	if err != nil {
		t.Fatalf("elementToBytesLike: %v", err)
	}

	var resp xrvTestResponse
	if err := xml.Unmarshal(reserialized, &resp); err != nil {
		t.Fatalf("xml.Unmarshal(reserialized) returned an error (fails CLOSED -- not the finding this test pins): %v", err)
	}

	// This IS the finding: no error, but the genuinely-present Issuer
	// silently failed to bind and is nil -- a caller gating a security
	// check behind "if response.Issuer != nil" skips it entirely.
	if resp.Issuer != nil {
		t.Fatalf("expected the confirmed silent-drop (Issuer field nil despite being present in the document) but got %+v -- if this now fails, elementToBytes()'s collision behavior may have changed and this finding may be stale",
			resp.Issuer)
	}
}
