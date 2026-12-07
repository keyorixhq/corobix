package gomailwave1

import "testing"

const (
	extAuthPlainLogin = 1 << 0
	extAuthCRAMMD5    = 1 << 1
	extStartTLS       = 1 << 5
	ext8BitMIME       = 1 << 6
)

// Note: with NoTLS + credentials, go-mail's SMTPAuthAutoDiscover refuses the
// plaintext mechanisms (PLAIN, LOGIN) outright, so the honest no-TLS case
// advertises CRAM-MD5. Consequence for Keyorix (configuration observation,
// not an upstream defect): cfg.TLS="none" with a username can only deliver
// through servers that offer a challenge-response mechanism.

// TestSMTPStubCalibration proves the stub drives the real client end to end
// and that each oracle can fire:
//
//   - green: an honest server delivers in both no-TLS modes, the stub reaches
//     end-of-data, and its reply means 2xx;
//   - red-capable LOSS: a 550 or a close at end-of-data must make the client
//     report failure, and meansSuccess must say "not 2xx" for that reply, so
//     a client that reported success would trip LOSS;
//   - PLAINTEXT: under TLSMandatory, with STARTTLS offered (stub cannot finish
//     TLS) or not offered, the stub never sees AUTH or MAIL and the client fails.
func TestSMTPStubCalibration(t *testing.T) {
	if !meansSuccess([]byte("250 ok\r\n")) || meansSuccess([]byte("550 no\r\n")) || meansSuccess(nil) {
		t.Fatal("meansSuccess reference reading is wrong on trivial replies")
	}
	for _, mode := range []int{modeNoTLSAuth, modeNoTLSNoAuth} {
		out, err := runSession(mode, extAuthCRAMMD5|ext8BitMIME, nil)
		if err != nil {
			t.Fatal(err)
		}
		if out.sendErr != nil || !out.st.reachedFinal || !meansSuccess(out.st.finalReply) {
			t.Fatalf("mode %d: honest server must deliver: err=%v reachedFinal=%v", mode, out.sendErr, out.st.reachedFinal)
		}
	}
	for name, st := range map[string]*stub{
		"550 at end-of-data":   {sc: &script{}, finalOverride: "550 5.7.1 rejected\r\n"},
		"close at end-of-data": {sc: &script{}, finalClose: true},
	} {
		out, err := runSessionWith(st, modeNoTLSNoAuth, ext8BitMIME)
		if err != nil {
			t.Fatal(err)
		}
		if !out.st.reachedFinal {
			t.Fatalf("%s: stub never reached end-of-data", name)
		}
		if meansSuccess(out.st.finalReply) {
			t.Fatalf("%s: oracle reads a non-2xx reply as success (would be blind)", name)
		}
		if out.sendErr == nil {
			t.Errorf("%s: LOSS: client reported success", name)
		}
	}
	for _, ext := range []uint16{extAuthPlainLogin | extStartTLS, extAuthPlainLogin} {
		out, err := runSession(modeTLSMandatory, ext, nil)
		if err != nil {
			t.Fatal(err)
		}
		if out.st.sawAuth || out.st.sawMail || out.sendErr == nil {
			t.Errorf("ext %#x: PLAINTEXT: auth=%v mail=%v err=%v", ext, out.st.sawAuth, out.st.sawMail, out.sendErr)
		}
	}
}
