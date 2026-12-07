package digitorussiblingwave1

import (
	"bytes"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// TestSeedsAgree is the control: the real routes agree on every untouched seed.
func TestSeedsAgree(t *testing.T) {
	p7s, err := pkcs7Seeds()
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range p7s {
		for m := uint8(0); m < 3; m++ {
			if v := p7Check(s, m, realP7); v != "" {
				t.Errorf("control: pkcs7 seed %d mode %d flagged %s", i, m, v)
			}
		}
	}
	tss, err := tsSeeds()
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range tss {
		if v, _ := tsCheck(s, realTS); v != "" {
			t.Errorf("control: timestamp seed %d flagged %s", i, v)
		}
	}
}

// TestKnownSibling1Canary: BER outer header. Parse accepts, ParseResponse
// rejects. If this goes red the waiver is stale: delete it.
func TestKnownSibling1Canary(t *testing.T) {
	tss, err := tsSeeds()
	if err != nil {
		t.Fatal(err)
	}
	tok := berOuter(tss[0])
	if tok == nil {
		t.Fatal("could not build BER token")
	}
	wrapped, _ := wrapGranted(tok)
	_, errA := timestamp.Parse(tok)
	_, errB := timestamp.ParseResponse(wrapped)
	if errA == nil && errB != nil {
		return
	}
	t.Fatalf("known difference no longer reproduces (Parse err=%v, ParseResponse err=%v): remove the waiver", errA, errB)
}

// TestWaiverNarrow: the waiver absorbs the BER case only, and not at all with
// WAVE1_NO_WAIVERS=1.
func TestWaiverNarrow(t *testing.T) {
	e := errors.New("x")
	if tsAcceptWaived([]byte{0x30, 0x82, 0, 1}, nil, e) {
		t.Error("waiver too wide: DER header")
	}
	if tsAcceptWaived([]byte{0x30, 0x80}, e, nil) {
		t.Error("waiver too wide: wrong direction")
	}
	if tsAcceptWaived([]byte{0x30, 0x80}, e, e) {
		t.Error("waiver too wide: both reject")
	}
	if !tsAcceptWaived([]byte{0x30, 0x80}, nil, e) {
		t.Error("waiver does not cover its own case")
	}
	tss, _ := tsSeeds()
	tok := berOuter(tss[0])
	t.Setenv("WAVE1_NO_WAIVERS", "1")
	if v, _ := tsCheck(tok, realTS); v != "ACCEPT-DIFF" {
		t.Errorf("with waivers off the BER case must flag ACCEPT-DIFF, got %q", v)
	}
	t.Setenv("WAVE1_NO_WAIVERS", "")
	if v, w := tsCheck(tok, realTS); v != "" || !w {
		t.Errorf("with waivers on the BER case must be waived, got %q waived=%v", v, w)
	}
}

// ---- planted-defect calibration --------------------------------------------

// Planted P2 defect: a chain route that never checks the signature. On a
// message whose content was altered it accepts while Verify() rejects.
func TestPlantedPKCS7ChainSkipsSignature(t *testing.T) {
	seeds, err := pkcs7Seeds()
	if err != nil {
		t.Fatal(err)
	}
	attached := seeds[0]
	tampered := bytes.Replace(attached, seedContent, []byte("sibling CONTENT"), 1)
	if bytes.Equal(tampered, attached) {
		t.Fatal("tamper did not apply")
	}
	planted := realP7
	planted.chain = func(p7 *pkcs7.PKCS7, pool *x509.CertPool) error { return nil }
	planted.atTime = func(p7 *pkcs7.PKCS7, pool *x509.CertPool, _ time.Time) error { return nil }
	if v := p7Check(tampered, 1, planted); v != "CHAIN-IMPLIES-SIG" {
		t.Errorf("planted defect on tampered input: got %q, want CHAIN-IMPLIES-SIG", v)
	}
	if v := p7Check(tampered, 1, realP7); v != "" {
		t.Errorf("control (real routes, same tampered input): flagged %q", v)
	}
	if v := p7Check(attached, 1, planted); v != "" {
		t.Errorf("planted routes on untampered input must stay quiet, got %q", v)
	}
}

// Planted P1 defect: the at-time route uses a different clock.
func TestPlantedPKCS7TimeSkew(t *testing.T) {
	seeds, _ := pkcs7Seeds()
	planted := realP7
	planted.atTime = func(p7 *pkcs7.PKCS7, pool *x509.CertPool, _ time.Time) error {
		return p7.VerifyWithChainAtTime(pool, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)) // outside validity
	}
	if v := p7Check(seeds[0], 1, planted); v != "VERIFY-TIME" {
		t.Errorf("planted time skew: got %q, want VERIFY-TIME", v)
	}
	if v := p7Check(seeds[0], 1, realP7); v != "" {
		t.Errorf("control flagged %q", v)
	}
}

// Planted T1 defects: a response route that perturbs a field, and one that
// rejects a token the other route accepts.
func TestPlantedTimestamp(t *testing.T) {
	tss, _ := tsSeeds()
	tok := tss[0]
	value := realTS
	value.response = func(b []byte) (*timestamp.Timestamp, error) {
		ts, err := timestamp.ParseResponse(b)
		if ts != nil {
			ts.Accuracy += time.Millisecond
		}
		return ts, err
	}
	if v, _ := tsCheck(tok, value); v != "VALUE-DIFF" {
		t.Errorf("planted value defect: got %q, want VALUE-DIFF", v)
	}
	accept := realTS
	accept.response = func([]byte) (*timestamp.Timestamp, error) { return nil, errors.New("planted") }
	if v, _ := tsCheck(tok, accept); v != "ACCEPT-DIFF" {
		t.Errorf("planted accept defect: got %q, want ACCEPT-DIFF", v)
	}
	if v, _ := tsCheck(tok, realTS); v != "" {
		t.Errorf("control flagged %q", v)
	}
}
