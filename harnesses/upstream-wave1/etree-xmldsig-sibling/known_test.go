package siblingwave1

import (
	"bytes"
	"regexp"
	"testing"

	"github.com/beevik/etree"
)

// Narrow waivers for understood differences (goxmldsig v1.6.1, etree v1.8.1).
// Each has a canary: the canary fails when the difference goes away, so the
// waiver cannot outlive the behaviour it covers.

// K1 CANON-PURE, exclusive C14N only: Canonicalize runs
// etreeutils.TransformExcC14n on the input element in place before
// serializing (read in canonicalize.go). Waived for the exclusive
// canonicalizer (index 1) and nothing else.
func canonPureWaived(canon int) bool { return canon == 1 }

// K2 VERIFY-SIBLINGS, stale parent: SigningContext.SignEnveloped returns
// el.Copy() with the Signature appended to Child directly, so
// Signature.Parent() is not the returned element. Validate on that
// in-memory tree can reject what the serialize + reparse accepts. Waived
// only when that exact shape holds: the Signature's parent pointer is not
// the signed root, the in-memory verdict is "reject" and the reparse's is
// "accept".
func verifySiblingsWaived(signed *etree.Element, memErr, reparseErr error) bool {
	for _, c := range signed.ChildElements() {
		if isSignature(c) && c.Parent() != signed {
			return memErr != nil && reparseErr == nil
		}
	}
	return false
}

// Not waived, kept as stubs so the oracles in oracles_test.go stay uniform:
// these oracles had no unexplained difference in the observation run.
func parseSiblingsWaived(raw []byte) bool       { return false }
func signDigestWaived(root *etree.Element) bool { return false }

func TestKnownCanaryCanonPureExclusive(t *testing.T) {
	root := parse([]byte(`<a xmlns:u="urn:unused"><b xmlns:v="urn:v"><c/></b></a>`))
	el := root.ChildElements()[0]
	before := serialize(root)
	if _, err := canonicalizers[1]().Canonicalize(el); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, serialize(root)) {
		t.Fatal("exclusive Canonicalize no longer changes its input: remove waiver K1")
	}
}

func TestKnownCanaryStaleSignatureParent(t *testing.T) {
	root := parse(serialize(genDoc(genSeeds[2])))
	root.CreateAttr("ID", "_wave1")
	_, s1, ok := signView(root, 2)
	if !ok {
		t.Fatal("sign failed")
	}
	r1 := parse(serialize(s1))
	memErr, reErr := validate(s1), validate(r1)
	if !verifySiblingsWaived(s1, memErr, reErr) {
		t.Fatalf("shape of K2 gone (mem=%v reparse=%v): remove waiver K2", memErr, reErr)
	}
}

func TestKnownNarrowK2OtherDocsStillCompared(t *testing.T) {
	// a doc whose in-memory tree verifies must not be waived
	root := parse(serialize(genDoc(genSeeds[0])))
	root.CreateAttr("ID", "_wave1")
	_, s1, ok := signView(root, 2)
	if !ok {
		t.Fatal("sign failed")
	}
	if verifySiblingsWaived(s1, validate(s1), validate(parse(serialize(s1)))) {
		t.Fatal("K2 waives a case where both routes agree")
	}
}

// K3 C14N-SIBLINGS, inherited namespaces: for a non-root element the C14N 1.0
// route renders the ancestors' in-scope xmlns declarations
// (enhanceNamespaceAttributes) and the C14N 1.1 route does not. Waived only
// when the element has a parent and the two outputs are identical once every
// xmlns declaration is removed from both.
var xmlnsDecl = regexp.MustCompile(` xmlns(:[A-Za-z_][^=\s]*)?="[^"]*"`)

func c14nSiblingsWaived(el *etree.Element, c10, c11 []byte) bool {
	if el.Parent() == nil || el.Parent().Parent() == nil {
		return false
	}
	return bytes.Equal(xmlnsDecl.ReplaceAll(c10, nil), xmlnsDecl.ReplaceAll(c11, nil))
}

func TestKnownCanaryC14NInheritedNamespaces(t *testing.T) {
	b := parse([]byte(`<a xmlns:x="urn:x"><b/></a>`)).ChildElements()[0]
	c10, _ := canonicalizers[2]().Canonicalize(b)
	c11, _ := canonicalizers[0]().Canonicalize(b)
	if bytes.Equal(c10, c11) {
		t.Fatal("C14N 1.1 now renders inherited namespaces: remove waiver K3")
	}
	if !c14nSiblingsWaived(b, c10, c11) {
		t.Fatal("K3 does not cover its own canary")
	}
}

func TestKnownNarrowK3OtherDifferencesStillCompared(t *testing.T) {
	b := parse([]byte(`<a xmlns:x="urn:x"><b k="1"/></a>`)).ChildElements()[0]
	if c14nSiblingsWaived(b, []byte(`<b xmlns:x="urn:x" k="1"></b>`), []byte(`<b k="2"></b>`)) {
		t.Fatal("K3 waives a non-namespace difference")
	}
	root := parse([]byte(`<a xmlns:x="urn:x"/>`))
	if c14nSiblingsWaived(root, []byte(`<a xmlns:x="urn:x"></a>`), []byte(`<a></a>`)) {
		t.Fatal("K3 waives a root element")
	}
}
