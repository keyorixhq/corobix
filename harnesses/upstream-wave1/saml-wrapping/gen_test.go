package samlwrap

import (
	"fmt"
	"strings"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// The generator is the IdP. It writes a SAML Response from a Spec, signs it
// with goxmldsig, serializes and reparses (so the K2 stale-parent bug of
// SignEnveloped is never in play) and moves the Signature after the Issuer.
// Everything the Spec chooses is signed content: the expected identity of the
// signed document is a function of the Spec alone (Spec.expected).

// seg is one text piece of a value; join says how it is attached to the
// previous piece: 0 adjacent, 1 after a comment, 2 as CDATA, 3 after a
// processing instruction. The value is always the concatenation of the texts.
type seg struct {
	text string
	join int
}

type Spec struct {
	Sign   int // 0 Assertion signed, 1 Response signed, 2 both
	Prefix int // 0 own declarations, 1 default namespaces, 2 inherited from root, 3 redundant
	Canon  int // 0 exc, 1 exc+comments, 2 c14n10, 3 c14n10+comments, 4 c14n11
	Name   []seg
	Email  []seg
	Groups []string
}

var textPool = []string{"alice", "@corp.example", ".attacker.invalid", "admin", "bob", "x", "root@corp"}

func join(segs []seg) string {
	var b strings.Builder
	for _, s := range segs {
		b.WriteString(s.text)
	}
	return b.String()
}

func renderSegs(segs []seg) string {
	var b strings.Builder
	for i, s := range segs {
		if i > 0 {
			switch s.join {
			case 1:
				b.WriteString("<!--c-->")
			case 3:
				b.WriteString("<?pi x?>")
			}
		}
		if i > 0 && s.join == 2 {
			b.WriteString("<![CDATA[" + s.text + "]]>")
		} else {
			b.WriteString(s.text)
		}
	}
	return b.String()
}

// expected is what the IdP signed.
func (s Spec) expected() ident {
	return ident{
		AssertionID: "_a1", NameID: join(s.Name), Audience: spEntity + ",",
		NotAfter: fx().now.Add(5 * 60e9).UTC().Format("2006-01-02T15:04:05Z"),
		Attrs:    map[string]string{emailAttr: join(s.Email), groupAttr: strings.Join(s.Groups, "|")},
	}
}

func defaultSpec() Spec {
	return Spec{Name: []seg{{text: "alice"}, {text: "@corp.example"}}, Email: []seg{{text: "alice@corp.example"}}, Groups: []string{"staff"}}
}

type sty struct {
	pp, ap                       string
	deflt, atScope, atRoot, both bool
}

func styleOf(p int) sty {
	switch p % 4 {
	case 1:
		return sty{deflt: true, atScope: true}
	case 2:
		return sty{pp: "p", ap: "a", atRoot: true}
	case 3:
		return sty{pp: "samlp", ap: "saml", atScope: true, atRoot: true}
	}
	return sty{pp: "samlp", ap: "saml", atScope: true}
}

// open writes a start tag for ns:local, with the namespace declarations this
// style puts there. scope marks an element that opens a namespace (Response,
// Issuer, Assertion); root marks the Response.
func (s sty) open(ns, local, attrs string, scope, root bool) (open, closeTag string) {
	pfx := s.ap
	if ns == nsProto {
		pfx = s.pp
	}
	name := local
	if pfx != "" {
		name = pfx + ":" + local
	}
	var decl string
	add := func(n string) {
		switch {
		case s.deflt:
			decl += fmt.Sprintf(` xmlns="%s"`, n)
		case n == nsProto:
			decl += fmt.Sprintf(` xmlns:%s="%s"`, s.pp, n)
		default:
			decl += fmt.Sprintf(` xmlns:%s="%s"`, s.ap, n)
		}
	}
	if (s.atScope && scope) || (s.atRoot && root && !s.deflt) {
		add(ns)
	}
	if s.atRoot && root && !s.deflt {
		other := nsAssert
		if ns == nsAssert {
			other = nsProto
		}
		add(other)
	}
	return "<" + name + decl + attrs + ">", "</" + name + ">"
}

func (sp Spec) build() string {
	f := fx()
	t := f.now.Format("2006-01-02T15:04:05Z")
	t5 := f.now.Add(5 * 60e9).Format("2006-01-02T15:04:05Z")
	tm := f.now.Add(-60e9).Format("2006-01-02T15:04:05Z")
	st := styleOf(sp.Prefix)
	el := func(ns, local, attrs string, scope bool, inner string) string {
		o, c := st.open(ns, local, attrs, scope, false)
		return o + inner + c
	}
	a := func(local, attrs string, inner string) string { return el(nsAssert, local, attrs, false, inner) }
	var groups strings.Builder
	for _, g := range sp.Groups {
		groups.WriteString(a("AttributeValue", "", g))
	}
	assertion := el(nsAssert, "Assertion", fmt.Sprintf(` ID="_a1" Version="2.0" IssueInstant="%s"`, t), true,
		a("Issuer", "", idpEntity)+
			a("Subject", "",
				a("NameID", ` Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"`, renderSegs(sp.Name))+
					a("SubjectConfirmation", ` Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"`,
						a("SubjectConfirmationData", fmt.Sprintf(` NotOnOrAfter="%s" Recipient="%s"`, t5, acsURL), "")))+
			a("Conditions", fmt.Sprintf(` NotBefore="%s" NotOnOrAfter="%s"`, tm, t5),
				a("AudienceRestriction", "", a("Audience", "", spEntity)))+
			a("AuthnStatement", fmt.Sprintf(` AuthnInstant="%s" SessionIndex="_s1"`, t),
				a("AuthnContext", "", a("AuthnContextClassRef", "", "urn:oasis:names:tc:SAML:2.0:ac:classes:Password")))+
			a("AttributeStatement", "",
				a("Attribute", fmt.Sprintf(` Name="%s"`, emailAttr), a("AttributeValue", "", renderSegs(sp.Email)))+
					a("Attribute", fmt.Sprintf(` Name="%s"`, groupAttr), groups.String())))
	ro, rc := st.open(nsProto, "Response", fmt.Sprintf(` ID="_r1" Version="2.0" IssueInstant="%s" Destination="%s"`, t, acsURL), true, true)
	p := func(local, attrs, inner string) string {
		o, c := st.open(nsProto, local, attrs, false, false)
		return o + inner + c
	}
	return ro + el(nsAssert, "Issuer", "", true, idpEntity) +
		p("Status", "", p("StatusCode", ` Value="urn:oasis:names:tc:SAML:2.0:status:Success"`, "")) +
		assertion + rc
}

func canonicalizer(c int) dsig.Canonicalizer {
	switch c % 5 {
	case 1:
		return dsig.MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList("")
	case 2:
		return dsig.MakeC14N10RecCanonicalizer()
	case 3:
		return dsig.MakeC14N10WithCommentsCanonicalizer()
	case 4:
		return dsig.MakeC14N11Canonicalizer()
	}
	return dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
}

// signed signs el and returns the reparsed element with the Signature right
// after the Issuer (where IdPs put it); moving it does not change the digest
// because the enveloped-signature transform removes it first.
func signed(el *etree.Element, canon int) *etree.Element {
	ctx := dsig.NewDefaultSigningContext(fx().ks)
	must(ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod))
	ctx.Canonicalizer = canonicalizer(canon)
	out, err := ctx.SignEnveloped(el)
	must(err)
	out = reparse(out)
	var sig *etree.Element
	for _, c := range out.ChildElements() {
		if c.Tag == "Signature" {
			sig = c
		}
	}
	if sig == nil {
		panic("no Signature after signing")
	}
	out.RemoveChild(sig)
	at := 0
	for i, c := range out.Child {
		if e, ok := c.(*etree.Element); ok && e.Tag == "Issuer" {
			at = i + 1
			break
		}
	}
	out.InsertChildAt(at, sig)
	return reparse(out)
}

// Doc is the signed document as an element tree.
func (sp Spec) Doc() *etree.Element {
	d := etree.NewDocument()
	must(d.ReadFromString(sp.build()))
	root := d.Root()
	if sp.Sign == 0 || sp.Sign == 2 {
		old := assertionOf(root)
		// An Assertion whose prefixes are declared on the Response cannot be
		// serialized alone: sign a copy carrying the in-scope declarations, then
		// take them off again (same infoset, so the signature stays valid).
		scoped := old.Copy()
		var added []string
		for _, a := range root.Attr {
			if (a.Space == "xmlns" || (a.Space == "" && a.Key == "xmlns")) && scoped.SelectAttr(a.FullKey()) == nil {
				scoped.CreateAttr(a.FullKey(), a.Value)
				added = append(added, a.FullKey())
			}
		}
		sa := signed(scoped, sp.Canon)
		for _, k := range added {
			sa.RemoveAttr(k)
		}
		root.RemoveChild(old)
		root.AddChild(sa)
		root = reparse(root)
	}
	if sp.Sign == 1 || sp.Sign == 2 {
		root = signed(root, sp.Canon)
	}
	return root
}

func (sp Spec) Bytes() []byte {
	d := etree.NewDocument()
	d.SetRoot(sp.Doc())
	b, err := d.WriteToBytes()
	must(err)
	return b
}

func hasNS(e *etree.Element, ns, local string) bool { return e.Tag == local && e.NamespaceURI() == ns }

func assertionOf(root *etree.Element) *etree.Element {
	for _, c := range root.ChildElements() {
		if hasNS(c, nsAssert, "Assertion") {
			return c
		}
	}
	return nil
}
