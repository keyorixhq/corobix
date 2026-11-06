package webauthnsibling

import (
	"bytes"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// ---- planted-defect routes -------------------------------------------------

// D1: assertion route tolerates leftover authData bytes (retries without the
// last byte), the registration route does not.
func plantD1() routes {
	r := realRoutes()
	real := r.assertAuthData
	r.assertAuthData = func(e envelope, ad []byte) (protocol.AuthenticatorData, bool) {
		if v, ok := real(e, ad); ok || len(ad) == 0 {
			return v, ok
		}
		return real(e, ad[:len(ad)-1])
	}
	return r
}

// D2: registration stores a corrupted key (last byte of the stored encoding
// flipped), the realistic shape of a bad normalisation on the register route.
func plantD2() routes {
	r := realRoutes()
	real := r.regKey
	r.regKey = func(key []byte) ([]byte, bool) {
		s, ok := real(key)
		if !ok || len(s) == 0 {
			return s, ok
		}
		s = append([]byte(nil), s...)
		s[len(s)-1] ^= 0x01
		return s, true
	}
	return r
}

// D3: assertion envelope omits the zero-length credential id check (the one
// the library's own comment says the registration path already has).
func plantD3() routes {
	r := realRoutes()
	real := r.assertEnv
	r.assertEnv = func(e envelope) (envView, bool) {
		if v, ok := real(e); ok {
			return v, ok
		}
		raw := strings.NewReplacer("\r", "", "\n", "").Replace(e.ID)
		if raw == "" && e.Type == "public-key" && len(e.RawID) == 0 {
			return envView{ID: e.ID, Type: e.Type, RawID: e.RawID}, true
		}
		return envView{}, false
	}
	return r
}

// ---- trigger inputs --------------------------------------------------------

var (
	trigD1 = append(validAuthData(), 0x00)                      // valid + 1 leftover byte
	trigD2 = validEC2Key()                                      // valid P-256 key
	trigD3 = envelope{ID: "\n", RawID: nil, Type: "public-key"} // id decodes to no bytes
	okEnvs = []envelope{validEnvelope(), {ID: "AQ", RawID: []byte{1}, Type: "public-key", Attach: "platform", Ext: []byte(`{}`)}}
)

func hasName(vs []string, n string) bool {
	for _, v := range vs {
		if v == n {
			return true
		}
	}
	return false
}

func seedAuthData() [][]byte {
	return [][]byte{
		validAuthData(),
		attestedAuthData(0x41, []byte{1, 2, 3}, validOKPKey()),
		attestedAuthData(0xc1, []byte{1}, append(validEC2Key(), 0xa1, 0x61, 'x', 0x01)), // ED flag + extension map
		attestedAuthData(0x01, nil, nil),
		validAuthData()[:36],
		trigD1,
		bytes.Repeat([]byte{0x41}, 37),
	}
}

func seedKeys() [][]byte {
	return [][]byte{validEC2Key(), validOKPKey(), {0xa0}, {0xa1, 0x01, 0x02}, append(validEC2Key(), 0x00)}
}

// ---- control + planted-defect self-test -----------------------------------

// TestControlRunNoFlags: unmodified routes, all seeds and all planted-defect
// trigger inputs, must yield zero flags.
func TestControlRunNoFlags(t *testing.T) {
	r := realRoutes()
	flags := 0
	for _, ad := range seedAuthData() {
		for _, e := range okEnvs {
			flags += len(oracleAuthData(r, e, ad))
		}
	}
	for _, k := range seedKeys() {
		flags += len(oracleKey(r, k))
	}
	for _, e := range append(okEnvs, trigD3) {
		flags += len(oracleEnvelope(r, e))
	}
	for _, b := range [][]byte{creationJSON(validEnvelope(), validAuthData()), requestJSON(validEnvelope(), validAuthData()), []byte(`{}`), nil, append(creationJSON(validEnvelope(), validAuthData()), ' ', '{')} {
		flags += len(oracleBody(b))
	}
	if flags != 0 {
		t.Fatalf("control run: %d flags on unmodified routes, want 0", flags)
	}
}

// TestPlantedDefectsFlagged: each planted defect is flagged by exactly its
// own pair's oracle, and by none of the other pairs' oracles.
func TestPlantedDefectsFlagged(t *testing.T) {
	cases := []struct {
		name  string
		r     routes
		want  func() []string
		other []func(routes) []string
	}{
		{"D1 assertion tolerates leftover authData", plantD1(),
			func() []string { return oracleAuthData(plantD1(), validEnvelope(), trigD1) },
			[]func(routes) []string{func(r routes) []string { return oracleKey(r, trigD2) }, func(r routes) []string { return oracleEnvelope(r, trigD3) }}},
		{"D2 registration stores corrupted key", plantD2(),
			func() []string { return oracleKey(plantD2(), trigD2) },
			[]func(routes) []string{func(r routes) []string { return oracleAuthData(r, validEnvelope(), trigD1) }, func(r routes) []string { return oracleEnvelope(r, trigD3) }}},
		{"D3 assertion accepts zero-length credential id", plantD3(),
			func() []string { return oracleEnvelope(plantD3(), trigD3) },
			[]func(routes) []string{func(r routes) []string { return oracleAuthData(r, validEnvelope(), trigD1) }, func(r routes) []string { return oracleKey(r, trigD2) }}},
	}
	wantName := []string{oAuthDataDecision, "O2", oEnvDecision}
	for i, c := range cases {
		got := c.want()
		if len(got) == 0 || !strings.HasPrefix(got[0], wantName[i]) {
			t.Errorf("%s: not flagged (got %v, want %s*)", c.name, got, wantName[i])
		}
		for _, o := range c.other {
			if v := o(c.r); len(v) != 0 {
				t.Errorf("%s: unrelated oracle flagged %v", c.name, v)
			}
		}
	}
}

// ---- canaries for the narrow waivers ---------------------------------------

// TestCanaryW1: the waived difference (AT flag clear) still reproduces:
// registration rejects, assertion accepts. If this goes red the waiver is
// obsolete and must be removed.
func TestCanaryW1(t *testing.T) {
	r := realRoutes()
	ad := attestedAuthData(0x01, nil, nil)[:37]
	_, regOK := r.regAuthData(validEnvelope(), ad)
	_, asOK := r.assertAuthData(validEnvelope(), ad)
	if regOK || !asOK {
		t.Fatalf("W1 canary: registration ok=%v assertion ok=%v, want false/true; remove waiver W1", regOK, asOK)
	}
}

// unusableKey is an EC2/ES256 key whose x coordinate is one byte long.
func unusableKey() []byte {
	k, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256),
		XCoord:        []byte{1},
		YCoord:        []byte{2},
	})
	if err != nil {
		panic(err)
	}
	return k
}

// TestCanaryW2: registration (fmt none) still enrolls a key that
// webauthncose.ParsePublicKey rejects. Red = waiver W2 obsolete.
func TestCanaryW2(t *testing.T) {
	r := realRoutes()
	k := unusableKey()
	stored, regOK := r.regKey(k)
	_, usable := r.assertKey(k)
	_, storedUsable := r.assertKey(stored)
	if !regOK || usable || storedUsable {
		t.Fatalf("W2 canary: registered=%v directUsable=%v storedUsable=%v, want true/false/false; remove waiver W2", regOK, usable, storedUsable)
	}
	if !waiversOff() && len(oracleKey(r, k)) != 0 {
		t.Fatal("W2 waiver not applied")
	}
}

// TestWaiversOffFires: with the waivers disabled the raw oracles fire on the
// canary inputs (run with WAVE1_NO_WAIVERS=1; skipped otherwise).
func TestWaiversOffFires(t *testing.T) {
	if !waiversOff() {
		t.Skip("set WAVE1_NO_WAIVERS=1")
	}
	r := realRoutes()
	if !hasName(oracleKey(r, unusableKey()), oKeyUnusable) {
		t.Error("W2 oracle did not fire with waivers off")
	}
	if !hasName(oracleAuthData(r, validEnvelope(), attestedAuthData(0x01, nil, nil)[:37]), oAuthDataDecision) {
		t.Error("W1 oracle did not fire with waivers off")
	}
}
