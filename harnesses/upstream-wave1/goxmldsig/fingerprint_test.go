package xmldsigwave1

import (
	"sort"
	"strings"

	"github.com/beevik/etree"
)

const dsigNS = "http://www.w3.org/2000/09/xmldsig#"

// fingerprint is an independent semantic summary of an element tree, used as
// the oracle for "did the signed content change". It deliberately shares no
// code with goxmldsig's canonicalizers, so a canonicalization bug in the
// library cannot hide a finding. What it compares:
//
//   - each element's resolved namespace URI and local name (NOT its prefix);
//   - each non-xmlns attribute's resolved namespace URI, local name and value,
//     sorted (attribute order carries no meaning);
//   - character data, with adjacent text and CDATA runs concatenated and
//     comments skipped (so a comment splitting a text node does not change
//     it — the comment-truncation class is about consumers, not this oracle);
//   - processing instructions (target + data), and child order.
//
// What it ignores: namespace declarations themselves, prefixes, comments,
// and any ds:Signature subtree (the enveloped signature is not signed content).
// Prefix-only changes therefore fingerprint equal even though C14N treats
// prefixes as significant — that is why prefix renaming is not in the
// harness's "must still verify" set.
func fingerprint(el *etree.Element) string {
	var b strings.Builder
	fpElem(&b, el)
	return b.String()
}

func isSignature(el *etree.Element) bool {
	return el.Tag == "Signature" && el.NamespaceURI() == dsigNS
}

func fpElem(b *strings.Builder, el *etree.Element) {
	b.WriteString("<{")
	b.WriteString(el.NamespaceURI())
	b.WriteString("}")
	b.WriteString(el.Tag)
	var attrs []string
	for _, a := range el.Attr {
		if a.Space == "xmlns" || (a.Space == "" && a.Key == "xmlns") {
			continue
		}
		attrs = append(attrs, "{"+a.NamespaceURI()+"}"+a.Key+"="+a.Value)
	}
	sort.Strings(attrs)
	for _, a := range attrs {
		b.WriteString(" ")
		b.WriteString(a)
	}
	b.WriteString(">")
	var text strings.Builder
	flush := func() {
		if text.Len() > 0 {
			b.WriteString("T(")
			b.WriteString(text.String())
			b.WriteString(")")
			text.Reset()
		}
	}
	for _, tok := range el.Child {
		switch t := tok.(type) {
		case *etree.CharData:
			text.WriteString(t.Data)
		case *etree.Comment:
			// skipped; does not end a text run
		case *etree.ProcInst:
			flush()
			b.WriteString("PI(" + t.Target + " " + t.Inst + ")")
		case *etree.Element:
			flush()
			if isSignature(t) {
				continue
			}
			fpElem(b, t)
		}
	}
	flush()
	b.WriteString("</>")
}

// mutableElements lists el and its descendants in document order, skipping
// any ds:Signature subtree.
func mutableElements(el *etree.Element) []*etree.Element {
	var out []*etree.Element
	var walk func(*etree.Element)
	walk = func(e *etree.Element) {
		if isSignature(e) {
			return
		}
		out = append(out, e)
		for _, c := range e.ChildElements() {
			walk(c)
		}
	}
	walk(el)
	return out
}
