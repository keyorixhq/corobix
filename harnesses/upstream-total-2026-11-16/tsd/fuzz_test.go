package timestamp

import (
	"bytes"
	"testing"
)

// These fuzz targets exercise the DER-parsing entry points of the RFC 3161
// implementation against arbitrary bytes. The primary oracle everywhere is
// "no panic, no hang, no fatal"; FuzzParseRequest adds a Marshal round-trip
// oracle.

// FuzzParseRequest fuzzes the Time-Stamp request parser. Oracles:
//   - no panic/hang/fatal on any input;
//   - round trip: a request we just parsed must re-marshal and re-parse to an
//     equal hashed message (Marshal/ParseRequest are inverse on the fields the
//     parser keeps).
//
// Does NOT verify: that every field (nonce, policy, extensions) survives the
// round trip bit-for-bit, only the hashed message and that re-parsing succeeds.
func FuzzParseRequest(f *testing.F) {
	for _, s := range [][]byte{reqNonce, reqNoNonce, {}, {0x30, 0x00}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		req, err := ParseRequest(input)
		if err != nil || req == nil {
			return
		}
		der, err := req.Marshal()
		if err != nil {
			return
		}
		req2, err := ParseRequest(der)
		if err != nil {
			t.Fatalf("re-parse of Marshal output failed: %v\n  input=%x", err, input)
		}
		if !bytes.Equal(req.HashedMessage, req2.HashedMessage) {
			t.Fatalf("hashed message changed across Marshal round trip:\n  in =%x\n  out=%x",
				req.HashedMessage, req2.HashedMessage)
		}
	})
}

// FuzzParseResponse fuzzes the Time-Stamp response parser, which decodes the
// PKI status wrapper and then dispatches into Parse (pkcs7 + signature check).
// Oracle: no panic/hang/fatal on any input.
//
// Does NOT verify: that accepted responses are cryptographically valid, only
// that parsing hostile input stays memory-safe and terminating.
func FuzzParseResponse(f *testing.F) {
	for _, s := range [][]byte{respNonce, respRejection, {}, {0x30, 0x00}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		_, _ = ParseResponse(input)
	})
}

// FuzzParse fuzzes the raw TimeStampToken parser, which runs pkcs7.Parse,
// pkcs7 signature verification when certificates are present, and then decodes
// the tstInfo (times, accuracy, serial, extensions). Oracle: no
// panic/hang/fatal, including on adversarial accuracy/time encodings.
//
// Does NOT verify: signature correctness or that the decoded time is accurate,
// only memory safety and termination.
func FuzzParse(f *testing.F) {
	// A response embeds a TimeStampToken; use the responses as structural seeds.
	for _, s := range [][]byte{respNonce, {}, {0x30, 0x00}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		_, _ = Parse(input)
	})
}
