package siblingwave1

import (
	"bytes"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"fuzzcorpus/fuzzguard"
)

// ---- R2 --------------------------------------------------------------------

// checkCanon runs CANON-PURE and C14N-SIBLINGS on element idx of root.
func checkCanon(root *etree.Element, idx uint16) string {
	els := mutableElements(root)
	if len(els) == 0 || len(els) > maxElements {
		return ""
	}
	el := els[int(idx)%len(els)]
	var c10, c11 []byte
	var e10, e11 error
	for i, mk := range canonicalizers {
		before := serialize(root)
		out, err := mk().Canonicalize(el)
		after := serialize(root)
		if !bytes.Equal(before, after) {
			if waiversOff() || !canonPureWaived(i) {
				return "CANON-PURE: " + canonNames[i] + " Canonicalize changed its input element"
			}
		}
		switch i {
		case 0:
			c11, e11 = out, err
		case 2:
			c10, e10 = out, err
		}
	}
	if hasXMLAttr(el) {
		return ""
	}
	if (e10 == nil) != (e11 == nil) {
		return "C14N-SIBLINGS: one of C14N 1.0 / 1.1 returned an error and the other did not"
	}
	if e10 == nil && !bytes.Equal(c10, c11) {
		if !waiversOff() && c14nSiblingsWaived(el, c10, c11) {
			return ""
		}
		return "C14N-SIBLINGS: C14N 1.0 and 1.1 output differ on an element with no xml:* attribute"
	}
	return ""
}

// ---- R3 --------------------------------------------------------------------

func signView(root *etree.Element, canon int) (digest string, signed *etree.Element, ok bool) {
	ctx, err := dsig.NewSigningContext(signer, [][]byte{signerCert})
	if err != nil {
		panic(err)
	}
	ctx.Canonicalizer = canonicalizers[canon%len(canonicalizers)]()
	s, err := ctx.SignEnveloped(root)
	if err != nil {
		return "", nil, false
	}
	for _, e := range s.FindElements(".//*") {
		if e.Tag == "DigestValue" {
			return e.Text(), s, true
		}
	}
	return "", nil, false
}

func checkSign(doc []byte, canon uint8) string {
	root := parse(doc)
	if root == nil || !nsWellFormed(root) || len(mutableElements(root)) > maxElements {
		return ""
	}
	for _, el := range mutableElements(root) {
		if isSignature(el) {
			return ""
		}
	}
	root.CreateAttr("ID", "_wave1")
	b := serialize(root)
	if b == nil {
		return ""
	}
	re := parse(b)
	if re == nil {
		return ""
	}
	d1, s1, ok1 := signView(root, int(canon))
	d2, _, ok2 := signView(re, int(canon))
	if ok1 != ok2 {
		return "SIGN-DIGEST: signing succeeded for the in-memory tree or its reparse but not both"
	}
	if !ok1 {
		return ""
	}
	if d1 != d2 {
		if !waiversOff() && signDigestWaived(root) {
			return ""
		}
		return "SIGN-DIGEST: DigestValue of the in-memory tree differs from that of its serialize + reparse"
	}
	r1 := parse(serialize(s1))
	if r1 == nil {
		return ""
	}
	memErr, reErr := validate(s1), validate(r1)
	if (memErr == nil) != (reErr == nil) {
		if !waiversOff() && verifySiblingsWaived(s1, memErr, reErr) {
			return ""
		}
		return "VERIFY-SIBLINGS: Validate verdict differs between the in-memory signed tree and its serialize + reparse"
	}
	return ""
}

// ---- fuzz targets ----------------------------------------------------------

var seedDocs = []string{
	`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0"><saml:Assertion Version="2.0"><saml:Issuer>https://idp.example.com</saml:Issuer></saml:Assertion></samlp:Response>`,
	`<root a="1" b="2"><child>content</child><empty/><mixed>one<b>two</b>three</mixed></root>`,
	`<doc xmlns="urn:default" xmlns:x="urn:x"><x:item x:k="v">t</x:item><item/><![CDATA[cdata text]]><?pi data?></doc>`,
	"<?xml version=\"1.0\"?>\n<!-- c --><a>\r\n<b xml:lang=\"en\">&amp;&lt;</b></a>",
}

var genSeeds = [][]byte{
	{1, 1, 3, 2, 0, 1, 2, 3, 4, 5, 6, 7},
	{2, 3, 2, 1, 4, 9, 9, 3, 0, 1, 1, 1, 2, 3},
	{4, 0, 3, 5, 1, 2, 3, 0, 5, 2, 1, 1, 4, 4},
}

func FuzzEtreeParseSiblings(f *testing.F) {
	for _, s := range seedDocs {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var res string
		fuzzguard.FuzzGuard(t.Fatalf, "etree parse routes", func() { res = checkParse(raw) })
		if res != "" {
			t.Fatal(res)
		}
	})
}

func FuzzDsigCanonSiblings(f *testing.F) {
	for i, g := range genSeeds {
		f.Add(g, uint16(i))
	}
	f.Fuzz(func(t *testing.T, gen []byte, idx uint16) {
		if len(gen) > maxDocBytes {
			return
		}
		var res string
		fuzzguard.FuzzGuard(t.Fatalf, "goxmldsig canonicalizer routes", func() {
			doc := serialize(genDoc(gen))
			root := parse(doc)
			if root == nil || !nsWellFormed(root) {
				reach('n')
				return
			}
			reach('c')
			res = checkCanon(root, idx)
		})
		if res != "" {
			t.Fatal(res)
		}
	})
}

func FuzzDsigSignVerifySiblings(f *testing.F) {
	for i, g := range genSeeds {
		f.Add(g, uint8(i))
	}
	f.Fuzz(func(t *testing.T, gen []byte, canon uint8) {
		if len(gen) > maxDocBytes {
			return
		}
		var res string
		fuzzguard.FuzzGuard(t.Fatalf, "goxmldsig sign/verify routes", func() {
			doc := serialize(genDoc(gen))
			if doc == nil {
				reach('p')
				return
			}
			reach('s')
			res = checkSign(doc, canon)
		})
		if res != "" {
			t.Fatal(res)
		}
	})
}
