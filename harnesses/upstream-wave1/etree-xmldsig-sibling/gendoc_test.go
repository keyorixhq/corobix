package siblingwave1

import (
	"strings"

	"github.com/beevik/etree"
)

// genDoc deterministically builds a well-formed document from fuzzer bytes,
// so (unlike raw XML mutation, where ~92% of inputs stopped parsing in a
// measured run) almost every input reaches the signing oracle. The grammar
// draws element/attribute names from SAML vocabulary, uses prefixed and
// default namespaces (declaring a prefix where first used, sometimes
// redundantly again lower down), and mixes element, text, CDATA, comment and
// processing-instruction children. Text comes from a small alphabet that
// includes XML-escaped characters, tab/CR/LF and non-ASCII runes, which are
// the inputs most likely to stress canonicalization.
type genReader struct {
	data []byte
	pos  int
}

func (g *genReader) next() byte {
	if g.pos >= len(g.data) {
		return 0
	}
	b := g.data[g.pos]
	g.pos++
	return b
}

var (
	genNames  = []string{"Response", "Assertion", "Issuer", "Subject", "NameID", "Conditions", "AttributeStatement", "Attribute", "AttributeValue", "Status", "StatusCode", "a", "b"}
	genAttrs  = []string{"Version", "Format", "Name", "Value", "NotBefore", "k"}
	genPrefix = []struct{ p, uri string }{
		{"", ""},
		{"saml", "urn:oasis:names:tc:SAML:2.0:assertion"},
		{"samlp", "urn:oasis:names:tc:SAML:2.0:protocol"},
		{"x", "urn:x"},
		{"", "urn:default"}, // default namespace
	}
	genAlphabet = []rune("abcxyz019 @.&<>\"'\t\n\ré€ ]")
)

const genMaxElements = 64

func (g *genReader) text() string {
	n := int(g.next() % 12)
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteRune(genAlphabet[int(g.next())%len(genAlphabet)])
	}
	return b.String()
}

func genDoc(data []byte) *etree.Element {
	g := &genReader{data: data}
	count := 0
	var build func(depth int, scope map[string]string) *etree.Element
	build = func(depth int, scope map[string]string) *etree.Element {
		count++
		ns := genPrefix[int(g.next())%len(genPrefix)]
		el := etree.NewElement(genNames[int(g.next())%len(genNames)])
		local := map[string]string{}
		for k, v := range scope {
			local[k] = v
		}
		declare := func(p, uri string) {
			if p == "" {
				el.CreateAttr("xmlns", uri)
			} else {
				el.CreateAttr("xmlns:"+p, uri)
			}
			local[p] = uri
		}
		if ns.uri != "" || ns.p != "" {
			el.Space = ns.p
			cur, ok := local[ns.p]
			redundant := g.next()%4 == 0
			if !ok || cur != ns.uri || redundant {
				declare(ns.p, ns.uri)
			}
		} else if cur, ok := local[""]; ok && cur != "" && g.next()%2 == 0 {
			declare("", "") // undeclare an inherited default namespace
		}
		for i, n := 0, int(g.next()%4); i < n; i++ {
			key := genAttrs[int(g.next())%len(genAttrs)]
			if el.SelectAttr(key) != nil {
				continue
			}
			if g.next()%5 == 0 {
				if _, ok := local["x"]; !ok {
					declare("x", "urn:x")
				}
				key = "x:" + key
			}
			el.CreateAttr(key, g.text())
		}
		if depth >= 5 {
			if t := g.text(); t != "" {
				el.CreateText(t)
			}
			return el
		}
		for i, n := 0, int(g.next()%5); i < n && count < genMaxElements; i++ {
			switch g.next() % 6 {
			case 0, 1:
				el.AddChild(build(depth+1, local))
			case 2:
				el.CreateText(g.text())
			case 3:
				el.CreateCData(strings.ReplaceAll(g.text(), "]]>", ""))
			case 4:
				el.CreateComment(strings.ReplaceAll(g.text(), "-", "_"))
			case 5:
				el.CreateProcInst("pi", strings.ReplaceAll(g.text(), "?>", ""))
			}
		}
		return el
	}
	return build(0, map[string]string{})
}
