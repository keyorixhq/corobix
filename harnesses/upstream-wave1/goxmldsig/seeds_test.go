package xmldsigwave1

import "testing"

// seedDocs are unsigned documents the harness signs itself. They cover the
// shapes a SAML IdP signs (namespaced Response/Assertion with attributes,
// a NameID text node, empty elements), plus mixed content, CDATA, a PI and a
// default namespace so each mutation op has something to act on.
var seedDocs = []string{
	`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>`,
	`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">user@example.com</saml:NameID></saml:Subject><saml:AttributeStatement><saml:Attribute Name="role"><saml:AttributeValue>viewer</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`,
	`<root a="1" b="2"><child>content</child><empty/><mixed>one<b>two</b>three</mixed></root>`,
	`<doc xmlns="urn:default" xmlns:x="urn:x"><x:item x:k="v">t</x:item><item/><![CDATA[cdata text]]><?pi data?></doc>`,
}

// TestOracleCalibration is the red/green check for the fuzz oracles, run on
// every seed and every canonicalizer:
//
//   - green: the signed baseline verifies, and the element Validate returns
//     fingerprints equal to the signed content (CRITICAL-2 quiet on a
//     legitimate document);
//   - red-capable: every content-changing op changes the fingerprint, so
//     CRITICAL-1 WOULD fire if the library accepted it; and the library
//     rejects it today;
//   - preserving ops leave the fingerprint unchanged and the library accepts
//     them (PRESERVE quiet).
func TestOracleCalibration(t *testing.T) {
	for si, s := range seedDocs {
		for canon := 0; canon < len(canonicalizers); canon++ {
			orig := signedBaseline([]byte(s), canon)
			if orig == nil {
				t.Fatalf("seed %d canon %d: baseline does not verify", si, canon)
			}
			ret, err := validate(orig)
			if err != nil || fingerprint(ret) != fingerprint(orig) {
				t.Fatalf("seed %d canon %d: returned element differs from signed content (err=%v)", si, canon, err)
			}
			for op := 0; op < opCount; op++ {
				m := parse(mutate(orig, op, uint16(si+1), "wave1"))
				if m == nil {
					t.Fatalf("seed %d op %s: mutated doc does not reparse", si, opNames[op])
				}
				changed := fingerprint(m) != fingerprint(orig)
				_, verr := validate(m)
				switch {
				case isPreserving(op) && changed:
					t.Errorf("seed %d canon %d op %s: preserving op changed the fingerprint", si, canon, opNames[op])
				case isPreserving(op) && verr != nil:
					t.Errorf("seed %d canon %d op %s: preserving op rejected: %v", si, canon, opNames[op], verr)
				case !isPreserving(op) && !changed:
					t.Errorf("seed %d canon %d op %s: content-changing op left fingerprint equal (oracle blind)", si, canon, opNames[op])
				case !isPreserving(op) && verr == nil:
					t.Errorf("seed %d canon %d op %s: CRITICAL content change accepted", si, canon, opNames[op])
				}
			}
		}
	}
}
