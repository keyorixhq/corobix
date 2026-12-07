package xmldsigwave1

// Input-to-sink taint harness (harnesses/fuzzguard/taint) over the existing
// sign + mutate + validate pipeline: the mutation payload carries the marker.
// Pre-registered contract: validating a signed document performs no file,
// network, command, query or template operation, so ANY flow is unexpected.

import (
	"testing"

	"fuzzcorpus/fuzzguard/taint"
)

func FuzzTaintXMLDSig(f *testing.F) {
	f.Add([]byte{1, 1, 3, 2, 0, 1, 2, 3, 4, 5, 6, 7}, uint8(0), uint8(0), uint16(0), "w")
	f.Add([]byte{2, 3, 2, 1, 4, 9, 9, 3, 0, 1, 1, 1, 2, 3}, uint8(9), uint8(1), uint16(1), "w")
	f.Add([]byte{4, 0, 3, 5, 1, 2, 3, 0, 5, 2, 1, 1, 4, 4}, uint8(11), uint8(2), uint16(2), "w")
	f.Fuzz(func(t *testing.T, gen []byte, opb, canon uint8, idx uint16, payload string) {
		taint.RequireOverlay(t.Fatalf)
		taint.Reset()
		defer taint.Check(t.Fatalf)
		if len(gen) > maxDocBytes {
			return
		}
		doc := serialize(genDoc(gen), false)
		if doc == nil {
			return
		}
		runCase(t, doc, opb, canon, idx, taint.Str(payload))
	})
}
