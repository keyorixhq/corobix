package cborwave1

import (
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// seeds returns structurally valid CTAP2-canonical encodings of the shapes a
// registration ceremony actually carries, built with go-webauthn's own
// encoder: attestation objects for the none / packed / compound formats and
// COSE keys for EC2, RSA and OKP. Plus two hand-assembled boundary shapes
// (depth exactly 5, and an empty map) so the depth/structure checks start
// at their edges. All seeds are expected to pass every oracle.
func seeds() [][]byte {
	authData := make([]byte, 37) // rpIdHash(32) | flags | signCount(4)
	authData[32] = 0x41          // UP | AT
	coord := make([]byte, 32)
	for i := range coord {
		coord[i] = byte(i + 1)
	}
	vals := []any{
		map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData},
		map[string]any{"fmt": "packed", "attStmt": map[string]any{"alg": -7, "sig": coord}, "authData": authData},
		map[string]any{"fmt": "compound", "authData": authData, "attStmt": []any{
			map[string]any{"fmt": "none", "attStmt": map[string]any{}},
			map[string]any{"fmt": "packed", "attStmt": map[string]any{"alg": -7, "sig": coord}},
		}},
		map[int]any{1: 2, 3: -7, -1: 1, -2: coord, -3: coord},     // EC2 P-256 ES256
		map[int]any{1: 3, 3: -257, -1: coord, -2: []byte{1, 0, 1}}, // RSA RS256
		map[int]any{1: 1, 3: -8, -1: 6, -2: coord},                 // OKP Ed25519
		[]any{[]any{[]any{[]any{[]any{1}}}}},                       // depth exactly 5
		map[string]any{},
	}
	var out [][]byte
	for _, v := range vals {
		b, err := webauthncbor.Marshal(v)
		if err != nil {
			panic(err)
		}
		out = append(out, b)
	}
	return out
}
