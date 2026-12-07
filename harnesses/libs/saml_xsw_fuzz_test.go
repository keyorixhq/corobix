// Typed/structural fuzz target: starts from a genuinely valid, signed SAML
// Response (saml_generator_test.go) and lets the fuzzer choose WHICH part of
// the structure to corrupt (digest, signature, reference URI, embedded
// certificate, KeyInfo, signature position/duplication, algorithm
// identifiers, or a same-ID duplicate-Assertion XSW shape) rather than
// mutating raw bytes with no notion of XML-DSig structure. This is meant to
// reach goxmldsig's validate.go (0% covered by the existing raw-bytes
// FuzzSAMLParseXMLResponse corpus) well past the outer well-formedness gate.
package libsfuzz

import (
	"testing"

	"github.com/beevik/etree"
)

// findAllByTag returns every descendant of root (root included) whose local
// tag name (namespace prefix stripped, matching etree's own Tag field)
// equals tag. Depth-first, matches how goxmldsig's own NSFindIterate/
// NSTraverse search for Signature elements irrespective of nesting depth.
func findAllByTag(root *etree.Element, tag string) []*etree.Element {
	var out []*etree.Element
	var walk func(*etree.Element)
	walk = func(e *etree.Element) {
		if e.Tag == tag {
			out = append(out, e)
		}
		for _, c := range e.ChildElements() {
			walk(c)
		}
	}
	walk(root)
	return out
}

// mutateBase64Text flips one byte (to payload[0]) at position
// targetIdx%len(text) in each matched element's text content -- used for
// DigestValue/SignatureValue, both base64 text, so almost any single-byte
// change is enough to break the encoded value without producing another
// syntactically-plausible base64 string of the same decoded length.
func mutateBase64Text(els []*etree.Element, targetIdx uint8, payload []byte) {
	if len(payload) == 0 {
		return
	}
	for _, el := range els {
		text := []byte(el.Text())
		if len(text) == 0 {
			continue
		}
		text[int(targetIdx)%len(text)] = payload[0]
		el.SetText(string(text))
	}
}

const xswAttackerNameID = "attacker@evil.example.com"

func FuzzSAMLSignatureWrapping(f *testing.F) {
	fx := newSAMLFixture()
	baseXML, _ := fx.buildSignedResponse("user@example.com")

	f.Add(uint8(0), uint8(0), []byte{})                                             // no-op control: must stay valid
	f.Add(uint8(1), uint8(0), []byte{0x01})                                         // flip a DigestValue byte
	f.Add(uint8(2), uint8(0), []byte{0x01})                                         // flip a SignatureValue byte
	f.Add(uint8(3), uint8(0), []byte("evil-id"))                                    // change Reference URI
	f.Add(uint8(4), uint8(0), []byte{0x30, 0x82})                                   // corrupt embedded X509Certificate
	f.Add(uint8(5), uint8(0), []byte{})                                             // strip KeyInfo
	f.Add(uint8(6), uint8(0), []byte{})                                             // reposition Signature to front
	f.Add(uint8(7), uint8(0), []byte{})                                             // duplicate Signature element
	f.Add(uint8(8), uint8(0), []byte("http://www.w3.org/2000/09/xmldsig#rsa-sha1")) // swap SignatureMethod algorithm
	f.Add(uint8(9), uint8(0), []byte("http://www.w3.org/2000/09/xmldsig#sha1"))     // swap DigestMethod algorithm
	f.Add(uint8(10), uint8(0), []byte(xswAttackerNameID))                           // XSW: duplicate same-ID Assertion, forged NameID
	f.Add(uint8(11), uint8(0), []byte(xswAttackerNameID))                           // tamper NameID text in place, signature untouched

	f.Fuzz(func(t *testing.T, mode uint8, targetIdx uint8, payload []byte) {
		doc := etree.NewDocument()
		if err := doc.ReadFromBytes(baseXML); err != nil {
			t.Skip()
		}
		root := doc.Root()
		if root == nil {
			t.Skip()
		}

		m := mode % 12
		switch m {
		case 0:
			// no corruption -- sanity control, checked below.
		case 1:
			mutateBase64Text(findAllByTag(root, "DigestValue"), targetIdx, payload)
		case 2:
			mutateBase64Text(findAllByTag(root, "SignatureValue"), targetIdx, payload)
		case 3:
			for _, el := range findAllByTag(root, "Reference") {
				if attr := el.SelectAttr("URI"); attr != nil && len(payload) > 0 {
					attr.Value = "#" + string(payload)
				}
			}
		case 4:
			for _, el := range findAllByTag(root, "X509Certificate") {
				text := []byte(el.Text())
				if len(text) > 0 && len(payload) > 0 {
					text[int(targetIdx)%len(text)] = payload[0]
					el.SetText(string(text))
				}
			}
		case 5:
			for _, el := range findAllByTag(root, "KeyInfo") {
				if p := el.Parent(); p != nil {
					p.RemoveChild(el)
				}
			}
		case 6:
			for _, el := range findAllByTag(root, "Signature") {
				if p := el.Parent(); p != nil {
					p.RemoveChild(el)
					p.InsertChildAt(0, el)
				}
			}
		case 7:
			for _, el := range findAllByTag(root, "Signature") {
				if p := el.Parent(); p != nil {
					p.AddChild(el.Copy())
				}
			}
		case 8:
			if len(payload) > 0 {
				for _, el := range findAllByTag(root, "SignatureMethod") {
					el.CreateAttr("Algorithm", string(payload))
				}
			}
		case 9:
			if len(payload) > 0 {
				for _, el := range findAllByTag(root, "DigestMethod") {
					el.CreateAttr("Algorithm", string(payload))
				}
			}
		case 10:
			// Classic XSW shape: append a sibling Assertion with the SAME ID
			// as the genuine one, forged NameID, carrying a copy of the
			// genuine (unmodified) Assertion+Signature nested inside it, so
			// the reused signature's Reference URI still matches an ID
			// present in the document. See
			// TestXSWDuplicateAssertionSameIDRejected for the non-fuzz,
			// always-run version of this same construction, confirmed
			// rejected (digest mismatch) by direct execution.
			assertions := findAllByTag(root, "Assertion")
			if len(assertions) == 1 && len(payload) > 0 {
				genuine := assertions[0]
				forged := genuine.Copy()
				for _, nid := range findAllByTag(forged, "NameID") {
					nid.SetText(string(payload))
				}
				wrapper := etree.NewElement("Wrapper")
				wrapper.AddChild(genuine.Copy())
				forged.AddChild(wrapper)
				root.AddChild(forged)
			}
		case 11:
			if len(payload) > 0 {
				for _, el := range findAllByTag(root, "NameID") {
					el.SetText(string(payload))
				}
			}
		}

		out, err := doc.WriteToBytes()
		if err != nil {
			t.Skip()
		}

		result, parseErr := fx.sp.ParseXMLResponse(out, []string{testRequestID}, fx.cur)

		if m == 0 && parseErr != nil {
			t.Fatalf("no-op mutation (mode=0) unexpectedly failed to parse: %v", parseErr)
		}

		// The one invariant actively enforced here (beyond "must not
		// panic"): whatever corruption mode ran, an accepted result must
		// never carry the attacker's injected NameID -- either the parse
		// failed outright, or the returned identity is still the original,
		// untampered one.
		if parseErr == nil && result != nil && result.Subject != nil && result.Subject.NameID != nil {
			if result.Subject.NameID.Value == xswAttackerNameID {
				t.Fatalf("SECURITY: mode=%d produced an ACCEPTED assertion with attacker-controlled NameID %q\nxml:\n%s", mode, result.Subject.NameID.Value, out)
			}
		}
	})
}
