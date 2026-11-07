package samlwrap

// Input-to-sink taint harness (harnesses/fuzzguard/taint) for the SAML service
// provider path (crewjam/saml ParseXMLResponse + goxmldsig). Some tokens of the
// document the wrapping generator builds are replaced by marker-bearing tokens.
// Pre-registered contract: parsing and verifying a SAML response performs no
// file, network, command, query or template operation; ANY flow is unexpected.

import (
	"testing"

	"fuzzcorpus/fuzzguard/taint"
)

func taintTokens(doc []byte, salt uint8) []byte {
	var out []byte
	n := 0
	for i := 0; i < len(doc); {
		c := doc[i]
		isTok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !isTok {
			out = append(out, c)
			i++
			continue
		}
		j := i
		for j < len(doc) && (doc[j] >= 'a' && doc[j] <= 'z' || doc[j] >= 'A' && doc[j] <= 'Z' || doc[j] >= '0' && doc[j] <= '9') {
			j++
		}
		n++
		if j-i >= 4 && (n+int(salt))%9 == 0 {
			out = append(out, taint.Marker()...)
		} else {
			out = append(out, doc[i:j]...)
		}
		i = j
	}
	return out
}

func FuzzTaintSAML(f *testing.F) {
	for _, s := range seeds() {
		f.Add(s, uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, salt uint8) {
		taint.RequireOverlay(t.Fatalf)
		taint.Reset()
		defer taint.Check(t.Fatalf)
		sp, steps := decode(data)
		doc, _ := build(sp, steps)
		_, _ = realVerifier(taintTokens(doc, salt))
	})
}
