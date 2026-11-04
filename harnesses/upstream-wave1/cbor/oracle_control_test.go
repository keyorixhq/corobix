package cborwave1

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// TestOracleFiresOnPermissiveMode is the red/green calibration for
// FuzzCBORWebAuthnModeAny's restriction oracles. Each input violates exactly
// one restriction of go-webauthn's DecMode. For each one it checks:
//
//   - red: the walker flags the violation, AND the library's DEFAULT
//     (permissive) mode accepts the input — so if go-webauthn's mode ever
//     degraded to default behaviour, checkRestrictions would fire on it;
//   - green: go-webauthn's real mode rejects it today.
//
// Without this, a clean fuzz run could equally mean "restrictions hold" or
// "the walker never detects anything".
func TestOracleFiresOnPermissiveMode(t *testing.T) {
	cases := []struct {
		name  string
		data  []byte
		flags func(walkResult) bool
	}{
		{"dup int key (non-shortest second)", []byte{0xa2, 0x01, 0x01, 0x18, 0x01, 0x02}, func(w walkResult) bool { return w.dupKey }},
		{"dup text key", []byte{0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02}, func(w walkResult) bool { return w.dupKey }},
		{"indefinite array", []byte{0x9f, 0x01, 0xff}, func(w walkResult) bool { return w.indef }},
		{"tag", []byte{0xc1, 0x1a, 0, 0, 0, 0}, func(w walkResult) bool { return w.tag }},
		{"depth 6", []byte{0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01}, func(w walkResult) bool { return w.maxDepth > 5 }},
	}
	for _, c := range cases {
		w, err := walk(c.data)
		if err != nil || w.end != len(c.data) {
			t.Fatalf("%s: walker should parse the whole input (err=%v end=%d)", c.name, err, w.end)
		}
		if !c.flags(w) {
			t.Errorf("%s: walker did not flag the violation (oracle would be blind)", c.name)
		}
		var v any
		if err := cbor.Unmarshal(c.data, &v); err != nil {
			t.Errorf("%s: default mode rejects it, so this case cannot show the oracle firing: %v", c.name, err)
		}
		if err := webauthncbor.Unmarshal(c.data, &v); err == nil {
			t.Errorf("%s: go-webauthn mode ACCEPTS it — restriction not enforced", c.name)
		}
	}
	// and a plain valid map is flagged by nothing
	w, err := walk([]byte{0xa2, 0x01, 0x01, 0x02, 0x02})
	if err != nil || w.dupKey || w.indef || w.tag || w.maxDepth != 1 {
		t.Errorf("walker false positive on a valid map: %+v err=%v", w, err)
	}
}
