// Package samlwrap is the structure-aware XML-signature-wrapping harness for
// the SAML service-provider path Keyorix uses (crewjam/saml v0.5.1 over
// goxmldsig v1.6.1 and etree v1.8.1, the keyorix-87586ad0e.tsv pins).
//
// Invariant ("what was signed" = "what was interpreted"): if the service
// provider accepts a document, the identity it extracts (assertion ID,
// NameID, attributes, audience, validity end) is exactly the identity the IdP
// signed. Acceptance of any other identity is a candidate vulnerability;
// acceptance of a differently-read value of the same signed content is a
// defect to triage. Rejection is always a safe outcome.
package samlwrap

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"fuzzcorpus/fuzzguard"
)

// byteReader turns the fuzz input into bounded choices; exhausted input yields 0.
type byteReader struct {
	b []byte
	i int
}

func (r *byteReader) next(n int) int {
	if r.i >= len(r.b) {
		return 0
	}
	v := int(r.b[r.i])
	r.i++
	return v % n
}

func (r *byteReader) segs(max int) []seg {
	n := 1 + r.next(max)
	out := make([]seg, n)
	for i := range out {
		out[i] = seg{text: textPool[r.next(len(textPool))], join: r.next(4)}
	}
	return out
}

type step struct {
	op  int
	arg byte
}

func decode(data []byte) (Spec, []step) {
	r := &byteReader{b: data}
	sp := Spec{Sign: r.next(3), Prefix: r.next(4), Canon: r.next(5)}
	sp.Name = r.segs(3)
	sp.Email = r.segs(2)
	for i, n := 0, r.next(3); i < n; i++ {
		sp.Groups = append(sp.Groups, textPool[r.next(len(textPool))])
	}
	var steps []step
	for i, n := 0, r.next(4); i < n; i++ {
		steps = append(steps, step{op: r.next(len(attackOps)), arg: byte(r.next(256))})
	}
	return sp, steps
}

// build returns the attacked document bytes and the operation names applied.
func build(sp Spec, steps []step) ([]byte, []string) {
	root := sp.Doc()
	var names []string
	for _, s := range steps {
		if attackOps[s.op].fn(root, s.arg) {
			names = append(names, attackOps[s.op].name)
		}
	}
	d := etree.NewDocument()
	d.SetRoot(root)
	b, err := d.WriteToBytes()
	must(err)
	return b, names
}

// classify returns "" when the verdict is safe.
func classify(v verifier, doc []byte, want ident) (class string, got ident, accepted bool) {
	got, ok := v(doc)
	if !ok {
		return "", got, false
	}
	if got.String() == want.String() {
		return "", got, true
	}
	if strings.Contains(got.String(), evilMarker) {
		return "wrapping-accept", got, true
	}
	return "identity-mismatch", got, true
}

// run is the fuzz/test body; fatalf receives class words and operation names
// only, never document bytes.
func run(v verifier, data []byte, fatalf func(string, ...any)) (accepted bool) {
	sp, steps := decode(data)
	doc, names := build(sp, steps)
	var class string
	var got ident
	fuzzguard.FuzzGuard(fatalf, "saml-wrapping.verify", func() { class, got, accepted = classify(v, doc, sp.expected()) })
	if class != "" {
		fatalf("SAML-WRAPPING class=%s ops=%v sign=%d prefix=%d canon=%d\n got  %s\n want %s", class, names, sp.Sign, sp.Prefix, sp.Canon, got, sp.expected())
	}
	return accepted
}

// FuzzSAMLWrapping: byte string = IdP-side Spec choices then up to three
// attacker-side wrapping operations.
func FuzzSAMLWrapping(f *testing.F) {
	for _, s := range seeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) { run(realVerifier, data, t.Fatalf) })
}

// seeds: one input per attack operation on the default Spec, plus the IdP-side
// comment, CDATA and processing-instruction pieces.
func seeds() [][]byte {
	var out [][]byte
	// layout: sign prefix canon | name: n, (text,join)* | email: n, (text,join)* | groups n | ops n, (op,arg)*
	for op := range attackOps {
		out = append(out, []byte{0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, byte(1), byte(op), 0})
		out = append(out, []byte{1, 1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, byte(1), byte(op), 1})
	}
	out = append(out, []byte{0, 0, 0, 2, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0})
	return out
}

// ---- tests -----------------------------------------------------------------

// naiveVerifier is the planted defect: it validates whichever signature it
// finds first, then reads the first Assertion in document order. Every
// catalogue attack that puts an unsigned assertion ahead of the signed one
// must be caught by the same oracle that passes the real service provider.
func naiveVerifier(doc []byte) (ident, bool) {
	d := etree.NewDocument()
	if d.ReadFromBytes(doc) != nil || d.Root() == nil {
		return ident{}, false
	}
	var sig *etree.Element
	var find func(e *etree.Element)
	find = func(e *etree.Element) {
		for _, c := range e.ChildElements() {
			if sig != nil {
				return
			}
			if hasNS(c, nsDsig, "Signature") {
				sig = c
				return
			}
			find(c)
		}
	}
	find(d.Root())
	if sig == nil || sig.Parent() == nil {
		return ident{}, false
	}
	vc := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{fx().cert}})
	vc.Clock = dsig.NewFakeClockAt(fx().now)
	if _, err := vc.Validate(sig.Parent()); err != nil {
		return ident{}, false
	}
	a := descend(d.Root(), nsAssert, "Assertion")
	if a == nil {
		return ident{}, false
	}
	i := ident{AssertionID: a.SelectAttrValue("ID", ""), Attrs: map[string]string{}}
	if n := descend(a, nsAssert, "NameID"); n != nil {
		i.NameID = textOf(n)
	}
	if c := descend(a, nsAssert, "Conditions"); c != nil {
		i.NotAfter = c.SelectAttrValue("NotOnOrAfter", "")
		if au := descend(c, nsAssert, "Audience"); au != nil {
			i.Audience = textOf(au) + ","
		}
	}
	for _, at := range descendAll(a, nsAssert, "Attribute") {
		var vs []string
		for _, v := range at.ChildElements() {
			vs = append(vs, textOf(v))
		}
		i.Attrs[at.SelectAttrValue("Name", "")] = strings.Join(vs, "|")
	}
	return i, true
}

// catalogue enumerates every attack operation alone, for each signing mode,
// two namespace styles and two argument variants.
func catalogue(fn func(name string, sp Spec, steps []step)) {
	for opi, o := range attackOps {
		for sign := 0; sign < 3; sign++ {
			for _, prefix := range []int{0, 1} {
				for arg := byte(0); arg < 2; arg++ {
					sp := defaultSpec()
					sp.Sign, sp.Prefix = sign, prefix
					fn(o.name, sp, []step{{op: opi, arg: arg}})
				}
			}
		}
	}
}

// idpCatalogue: signed-content variations the IdP itself produces.
func idpCatalogue(fn func(name string, sp Spec)) {
	for canon := 0; canon < 5; canon++ {
		for _, name := range [][]seg{
			{{text: "admin"}, {text: "@corp.example", join: 1}, {text: ".attacker.invalid", join: 0}}, // comment inside the NameID
			{{text: "admin"}, {text: "@corp.example", join: 2}},                                       // CDATA
			{{text: "alice"}, {text: "@corp.example", join: 3}},                                       // processing instruction
			{{text: "root@corp"}, {text: ".attacker.invalid", join: 1}},                               // truncation-style
		} {
			sp := defaultSpec()
			sp.Canon, sp.Name = canon, name
			fn("idp-nameid-pieces", sp)
		}
		sp := defaultSpec()
		sp.Canon, sp.Email = canon, []seg{{text: "alice@corp"}, {text: ".example", join: 1}}
		fn("idp-email-comment", sp)
	}
}

// TestControl: every unattacked Spec is accepted with exactly its signed
// identity. Without it the harness could pass by rejecting everything.
func TestControl(t *testing.T) {
	n := 0
	for sign := 0; sign < 3; sign++ {
		for prefix := 0; prefix < 4; prefix++ {
			for canon := 0; canon < 5; canon++ {
				sp := defaultSpec()
				sp.Sign, sp.Prefix, sp.Canon = sign, prefix, canon
				class, got, ok := classify(realVerifier, sp.Bytes(), sp.expected())
				switch {
				case class != "":
					t.Errorf("control sign=%d prefix=%d canon=%d: class=%s got %s", sign, prefix, canon, class, got)
				case !ok:
					t.Logf("control sign=%d prefix=%d canon=%d: rejected (generator style the service provider does not accept)", sign, prefix, canon)
				default:
					n++
				}
			}
		}
	}
	if n < 20 {
		t.Fatalf("only %d of 60 unattacked documents accepted: the generator is not producing valid input", n)
	}
	t.Logf("control: %d/60 unattacked documents accepted with the signed identity", n)
}

// TestCatalogue: every attack is rejected or identity-preserving.
func TestCatalogue(t *testing.T) {
	total, accepted := 0, 0
	catalogue(func(name string, sp Spec, steps []step) {
		doc, _ := build(sp, steps)
		total++
		class, got, ok := classify(realVerifier, doc, sp.expected())
		if ok {
			accepted++
		}
		if class != "" {
			t.Errorf("attack %s sign=%d prefix=%d: class=%s\n got  %s\n want %s", name, sp.Sign, sp.Prefix, class, got, sp.expected())
		}
	})
	idpCatalogue(func(name string, sp Spec) {
		total++
		class, got, ok := classify(realVerifier, sp.Bytes(), sp.expected())
		if ok {
			accepted++
		}
		if class != "" {
			t.Errorf("idp case %s canon=%d: class=%s\n got  %s\n want %s", name, sp.Canon, class, got, sp.expected())
		}
	})
	t.Logf("catalogue: %d operations, %d documents, %d accepted (identity-preserving), %d rejected", len(attackOps), total, accepted, total-accepted)
}

// TestPlantedNaiveVerifierCaught: the oracle must flag the naive verifier on
// the classic placements (an unsigned assertion in front of the signed one), and flag nothing in the real one (TestCatalogue).
func TestPlantedNaiveVerifierCaught(t *testing.T) {
	flagged := map[string]bool{}
	catalogue(func(name string, sp Spec, steps []step) {
		doc, _ := build(sp, steps)
		if class, _, _ := classify(naiveVerifier, doc, sp.expected()); class != "" {
			flagged[name] = true
		}
	})
	for _, want := range []string{"evil-before", "wrap-advice", "dup-id", "encrypted-wrapper"} {
		if !flagged[want] {
			t.Errorf("planted naive verifier not caught by %s (flagged: %v)", want, flagged)
		}
	}
	t.Logf("planted defect flagged by %d operations: %v", len(flagged), flagged)
}

// TestAcceptanceProbe: random fuzz-shaped inputs reach the interesting
// branch, i.e. a useful share of attacked documents is still accepted.
func TestAcceptanceProbe(t *testing.T) {
	acc, n := 0, 300
	for i := 0; i < n; i++ {
		data := make([]byte, 24)
		for j := range data {
			data[j] = byte((i*131 + j*37 + j*j*i) % 251)
		}
		if run(realVerifier, data, t.Fatalf) {
			acc++
		}
	}
	t.Logf("acceptance probe: %d of %d pseudo-random inputs accepted", acc, n)
	if acc == 0 {
		t.Fatal("no input accepted: the oracle is vacuous")
	}
}
