// Package xmldsigwave1 fuzzes russellhaering/goxmldsig v1.6.1 (Keyorix's pin,
// reached via internal/saml -> crewjam/saml) on the property that matters for
// SAML: ValidationContext.Validate must accept exactly the content that was
// signed.
//
// Upstream coverage (read before writing this): goxmldsig's own six fuzz
// targets (FuzzValidateXML, FuzzCanonicalize, FuzzSignRoundTrip,
// FuzzValidateWithCert, etreeutils FuzzNSTraverse/FuzzTransformExcC14n) are
// all crash/hang-only. FuzzSignRoundTrip signs then validates but never checks
// the validation result. harnesses/libs FuzzSAMLSignatureWrapping mutates the
// signature machinery (digest, signature value, Reference URI, KeyInfo,
// position) of ONE fixed SAML response at the crewjam layer. This harness
// differs in three ways: the signed document's shape comes from the fuzzer;
// the mutations target the signed CONTENT; and the oracle is a semantic
// fingerprint independent of the library's canonicalizers.
//
// Per input: parse doc (fuzzer bytes) -> set root ID -> SignEnveloped with a
// real ECDSA P-256 key, canonicalizer picked by the fuzzer (C14N 1.1 [the
// library default], exclusive C14N 1.0, C14N 1.0) -> serialize and reparse
// (what a relying party receives) -> Validate must accept this baseline;
// inputs whose baseline does not verify are skipped -> apply ONE mutation ->
// serialize, reparse, Validate. Oracles:
//
//	CRITICAL-1  accepted, and the mutated tree's fingerprint differs from the
//	            signed tree's: a content-changing mutation verified.
//	CRITICAL-2  accepted, and the element Validate RETURNS fingerprints
//	            differently from what was signed: consumers read unsigned data.
//	PRESERVE    a mutation that is content-preserving under all three
//	            canonicalizers (attribute reorder, comment insertion,
//	            empty-element syntax, redundant ns redeclaration) is rejected.
//	            A correctness/interop defect, not a security one.
//
// The CRITICAL checks are keyed on the fingerprint, not on which mutation
// was applied, so a "content-changing" op that happens to be a no-op cannot
// raise a false alarm.
package xmldsigwave1

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"fuzzcorpus/fuzzguard"
)

var (
	signer     *ecdsa.PrivateKey
	signerCert []byte
	certStore  *dsig.MemoryX509CertificateStore
)

func init() {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "wave1-idp"},
		NotBefore:    time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), // wide window: no clock bomb
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	signer, signerCert = k, der
	certStore = &dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{c}}
}

var canonicalizers = []func() dsig.Canonicalizer{
	dsig.MakeC14N11Canonicalizer,
	func() dsig.Canonicalizer { return dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("") },
	dsig.MakeC14N10RecCanonicalizer,
}

const (
	maxDocBytes = 4096
	maxElements = 200
	opCount     = 12
)

var opNames = [opCount]string{
	"set-text", "add-child", "remove-element", "rename-tag", "change-attr-value",
	"add-attr", "duplicate-element", "swap-children",
	"reorder-attrs", "insert-comment", "canonical-end-tags", "redundant-ns-redecl",
}

func isPreserving(op int) bool { return op >= 8 }

func parse(b []byte) *etree.Element {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(b); err != nil {
		return nil
	}
	return doc.Root()
}

func serialize(root *etree.Element, canonicalEndTags bool) []byte {
	doc := etree.NewDocument()
	doc.SetRoot(root)
	doc.WriteSettings.CanonicalEndTags = canonicalEndTags
	b, err := doc.WriteToBytes()
	if err != nil {
		return nil
	}
	return b
}

func validate(root *etree.Element) (*etree.Element, error) {
	ctx := dsig.NewDefaultValidationContext(certStore)
	return ctx.Validate(root)
}

// signedBaseline signs doc and returns the reparsed signed root, or nil when
// the input is not usable (unparseable, too large, or its signed form does
// not verify after a serialize/reparse round-trip).
//
// Runs inside FuzzGuard's goroutine, so it must not call t.Fatal.
func signedBaseline(doc []byte, canon int) *etree.Element {
	if len(doc) > maxDocBytes {
		return nil
	}
	root := parse(doc)
	if root == nil || len(mutableElements(root)) > maxElements {
		return nil
	}
	for _, el := range mutableElements(root) { // a pre-existing Signature would be found first
		for _, c := range el.ChildElements() {
			if isSignature(c) {
				return nil
			}
		}
	}
	root.CreateAttr("ID", "_wave1")
	ctx, err := dsig.NewSigningContext(signer, [][]byte{signerCert})
	if err != nil {
		panic(err) // only errors on a nil signer: a harness bug
	}
	ctx.Canonicalizer = canonicalizers[canon%len(canonicalizers)]()
	signed, err := ctx.SignEnveloped(root)
	if err != nil {
		return nil
	}
	b := serialize(signed, false)
	if b == nil {
		return nil
	}
	reparsed := parse(b)
	if reparsed == nil {
		return nil
	}
	if _, err := validate(reparsed); err != nil {
		return nil // sign/serialize/reparse does not round-trip for this shape; out of scope
	}
	return reparsed
}

// mutate applies op to a copy of orig and returns the serialized result.
func mutate(orig *etree.Element, op int, idx uint16, payload string) []byte {
	root := orig.Copy()
	els := mutableElements(root)
	target := els[int(idx)%len(els)]
	canonicalEndTags := false
	switch op {
	case 0: // set-text
		target.SetText(payload)
	case 1: // add-child
		target.CreateElement("injected").SetText(payload)
	case 2: // remove-element
		if p := target.Parent(); p != nil {
			p.RemoveChild(target)
		} else if len(els) > 1 {
			els[1].Parent().RemoveChild(els[1])
		}
	case 3: // rename-tag
		target.Tag = "renamed"
	case 4: // change-attr-value
		changed := false
		for i := range target.Attr {
			a := &target.Attr[i]
			if a.Space == "xmlns" || a.Key == "xmlns" {
				continue
			}
			a.Value = a.Value + "x" + payload
			changed = true
			break
		}
		if !changed {
			target.CreateAttr("injected", payload)
		}
	case 5: // add-attr
		target.CreateAttr("wave1injected", payload)
	case 6: // duplicate-element
		if p := target.Parent(); p != nil {
			p.AddChild(target.Copy())
		} else {
			target.AddChild(target.Copy())
		}
	case 7: // swap-children
		kids := target.ChildElements()
		if len(kids) >= 2 {
			a, z := kids[0], kids[len(kids)-1]
			ai, zi := a.Index(), z.Index()
			target.RemoveChildAt(zi)
			target.RemoveChildAt(ai)
			target.InsertChildAt(ai, z)
			target.InsertChildAt(zi, a)
		} else {
			target.CreateElement("injected")
		}
	case 8: // reorder-attrs
		for i, j := 0, len(target.Attr)-1; i < j; i, j = i+1, j-1 {
			target.Attr[i], target.Attr[j] = target.Attr[j], target.Attr[i]
		}
	case 9: // insert-comment
		c := etree.NewComment(strings.ReplaceAll(payload, "-", "_"))
		target.InsertChildAt(int(idx)%(len(target.Child)+1), c)
	case 10: // canonical-end-tags: <a/> written as <a></a>
		canonicalEndTags = true
	case 11: // redundant-ns-redecl: re-declare the target's own prefix binding on itself
		if target.Space != "" && target.SelectAttr("xmlns:"+target.Space) == nil {
			if uri := target.NamespaceURI(); uri != "" {
				target.CreateAttr("xmlns:"+target.Space, uri)
			}
		}
	}
	return serialize(root, canonicalEndTags)
}

// FuzzXMLDSigSignedContentMutation takes the document as raw XML bytes the
// fuzzer mutates freely. Broad but inefficient: in a measured 30s run 92% of
// executions stopped at "does not parse". FuzzXMLDSigGeneratedContentMutation
// is the efficient structural variant; both apply the same oracles.
func FuzzXMLDSigSignedContentMutation(f *testing.F) {
	for _, s := range seedDocs {
		for op := 0; op < opCount; op++ {
			f.Add([]byte(s), uint8(op), uint8(op%3), uint16(op), "wave1")
		}
	}
	f.Fuzz(func(t *testing.T, doc []byte, opb, canon uint8, idx uint16, payload string) {
		runCase(t, doc, opb, canon, idx, payload)
	})
}

// FuzzXMLDSigGeneratedContentMutation builds the document with genDoc, so it
// is always well-formed and the fuzzer's effort goes into document SHAPE
// (namespaces, mixed content, escaped and whitespace characters) instead of
// re-discovering XML syntax.
func FuzzXMLDSigGeneratedContentMutation(f *testing.F) {
	f.Add([]byte{1, 1, 3, 2, 0, 1, 2, 3, 4, 5, 6, 7}, uint8(0), uint8(0), uint16(0), "wave1")
	f.Add([]byte{2, 3, 2, 1, 4, 9, 9, 3, 0, 1, 1, 1, 2, 3}, uint8(9), uint8(1), uint16(1), "wave1")
	f.Add([]byte{4, 0, 3, 5, 1, 2, 3, 0, 5, 2, 1, 1, 4, 4}, uint8(11), uint8(2), uint16(2), "wave1")
	f.Fuzz(func(t *testing.T, gen []byte, opb, canon uint8, idx uint16, payload string) {
		if len(gen) > maxDocBytes {
			return
		}
		doc := serialize(genDoc(gen), false)
		if doc == nil {
			return
		}
		runCase(t, doc, opb, canon, idx, payload)
	})
}

func runCase(t *testing.T, doc []byte, opb, canon uint8, idx uint16, payload string) {
	if len(payload) > 64 {
		payload = payload[:64]
	}
	var (
		orig         *etree.Element
		mutated      []byte
		mutRoot, ret *etree.Element
		verr         error
	)
	op := int(opb) % opCount
	fuzzguard.FuzzGuard(t.Fatalf, "goxmldsig sign+mutate+validate", func() {
		if len(doc) > maxDocBytes {
			reach('p')
			return
		}
		pr := parse(doc)
		if pr == nil {
			reach('p')
			return
		}
		// Non-namespace-well-formed input (a prefix with no binding) is
		// skipped: TestTriageBaselineFailures showed every sign-then-verify
		// failure in the raw corpus came from such documents (inclusive C14N
		// only; logged as an observation, not a finding), and they cannot
		// reach the mutation oracle.
		if !nsWellFormed(pr) {
			reach('n')
			return
		}
		orig = signedBaseline(doc, int(canon))
		if orig == nil {
			reach('b')
			return
		}
		mutated = mutate(orig, op, idx, payload)
		if mutated != nil {
			mutRoot = parse(mutated)
		}
		if mutRoot == nil {
			reach('m')
			return
		}
		ret, verr = validate(mutRoot)
		if verr == nil {
			reach('a')
		} else {
			reach('r')
		}
	})
	if orig == nil || mutRoot == nil {
		return
	}
	signedFP := fingerprint(orig)
	if verr == nil {
		if fp := fingerprint(mutRoot); fp != signedFP {
			t.Fatalf("CRITICAL-1: Validate accepted a content-changing mutation (op=%s canon=%d)", opNames[op], int(canon)%len(canonicalizers))
		}
		if ret == nil {
			t.Fatalf("Validate returned nil element with nil error (op=%s)", opNames[op])
		}
		if fp := fingerprint(ret); fp != signedFP {
			t.Fatalf("CRITICAL-2: Validate returned an element whose content differs from what was signed (op=%s canon=%d)", opNames[op], int(canon)%len(canonicalizers))
		}
		return
	}
	if isPreserving(op) && fingerprint(mutRoot) == signedFP {
		t.Fatalf("PRESERVE: content-preserving mutation rejected (op=%s canon=%d): %v", opNames[op], int(canon)%len(canonicalizers), verr)
	}
}
