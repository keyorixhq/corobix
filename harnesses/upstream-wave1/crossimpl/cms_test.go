package crossimpl

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

// Pair b: digitorus/pkcs7 (Parse + Verify: signature over the content with the
// embedded signer certificate, no chain) vs `openssl cms -verify -noverify`
// (same scope: signature and signed attributes, no chain, no purpose check).

type cmsRes struct {
	ok      bool
	content []byte
}

func goCMS(der []byte) cmsRes {
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return cmsRes{}
	}
	if err := p7.Verify(); err != nil {
		return cmsRes{}
	}
	return cmsRes{true, p7.Content}
}

func opensslCMS(der []byte) (cmsRes, error) {
	r, err := runTool("CROSSIMPL_OPENSSL", "openssl",
		[]string{"cms", "-verify", "-inform", "DER", "-noverify", "-binary"}, der)
	if err != nil {
		return cmsRes{}, err
	}
	if r.TimedOut {
		return cmsRes{}, fmt.Errorf("%w: openssl timeout", ErrNoOracle)
	}
	return cmsRes{r.Code == 0, r.Out}, nil
}

func cmsClass(g, x cmsRes) string {
	switch {
	case g.ok && !x.ok:
		return "accept:go-only"
	case !g.ok && x.ok:
		return "accept:openssl-only"
	case g.ok && x.ok && !bytes.Equal(g.content, x.content):
		return "content-diff"
	}
	return ""
}

// ---- seeds ----------------------------------------------------------------

func cmsCert(key interface{}, pub interface{}) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "crossimpl"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return c
}

func cmsSeeds() [][]byte {
	var out [][]byte
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	type signer struct {
		cert *x509.Certificate
		key  interface{}
	}
	for _, s := range []signer{{cmsCert(ek, &ek.PublicKey), ek}, {cmsCert(rk, &rk.PublicKey), rk}} {
		for _, noAttr := range []bool{false, true} {
			sd, err := pkcs7.NewSignedData([]byte("hello cms"))
			if err != nil {
				panic(err)
			}
			if noAttr {
				err = sd.SignWithoutAttr(s.cert, s.key, pkcs7.SignerInfoConfig{})
			} else {
				err = sd.AddSigner(s.cert, s.key, pkcs7.SignerInfoConfig{})
			}
			if err != nil {
				panic(err)
			}
			der, err := sd.Finish()
			if err != nil {
				panic(err)
			}
			out = append(out, der)
		}
	}
	return out
}

func cmsBoth(t testing.TB, der []byte) (string, bool) {
	x, err := opensslCMS(der)
	if !oracleOrSkip(t, err) {
		return "", false
	}
	return cmsClass(goCMS(der), x), true
}

func FuzzCrossCMS(f *testing.F) {
	for _, s := range cmsSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 1<<16 {
			t.Skip()
		}
		cls, ok := cmsBoth(t, der)
		if !ok {
			return
		}
		if cls != "" && !cmsWaived(cls, der) {
			t.Fatalf("CMS oracle %s len=%d", cls, len(der))
		}
	})
}

// ---- calibration -----------------------------------------------------------

func TestCMSControlSeedsAgree(t *testing.T) {
	for i, s := range cmsSeeds() {
		cls, ok := cmsBoth(t, s)
		if !ok {
			return
		}
		if cls != "" {
			t.Errorf("seed %d: control disagrees: %s", i, cls)
		}
		if g := goCMS(s); !g.ok {
			t.Errorf("seed %d: Go rejects its own seed", i)
		}
	}
}

func TestCMSPlantedDefectsFlagged(t *testing.T) {
	seeds := cmsSeeds()
	plants := map[string]func(cmsRes) cmsRes{
		"accept-bad-signature": func(g cmsRes) cmsRes { return cmsRes{true, g.content} },
		"wrong-content":        func(g cmsRes) cmsRes { g.content = append([]byte("x"), g.content...); return g },
	}
	// a corrupted signature: openssl rejects; a planted Go that accepts it must be flagged
	bad := append([]byte{}, seeds[0]...)
	bad[len(bad)-3] ^= 0xff
	x, err := opensslCMS(bad)
	if !oracleOrSkip(t, err) {
		return
	}
	if x.ok {
		t.Skip("corrupted seed still verifies in openssl; planted test not applicable")
	}
	if cmsClass(plants["accept-bad-signature"](cmsRes{}), x) == "" {
		t.Error("planted accept of a corrupted signature not flagged")
	}
	good, _ := opensslCMS(seeds[0])
	if cmsClass(plants["wrong-content"](goCMS(seeds[0])), good) == "" {
		t.Error("planted wrong content not flagged")
	}
}

func TestAgreementRateCMS(t *testing.T) {
	seeds := cmsSeeds()
	hist := map[string]int{}
	n := 300
	if v := os.Getenv("CROSSIMPL_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	for i := 0; i < n; i++ {
		d := detData(i, 8)
		der := append([]byte{}, seeds[i%len(seeds)]...)
		for j := 0; j+1 < len(d); j += 2 {
			der[(int(d[j])<<8|int(d[j+1]))%len(der)] ^= byte(1 << (d[j] % 8))
			if j >= 2*(1+i%3) {
				break
			}
		}
		cls, ok := cmsBoth(t, der)
		if !ok {
			return
		}
		if cls == "" {
			cls = "agree"
			if goCMS(der).ok {
				cls = "agree:both-accept"
			} else {
				cls = "agree:both-reject"
			}
		} else if w := cmsWaivedBy(cls, der); w != "" {
			cls = "waived:" + w
		} else if os.Getenv("CROSSIMPL_SHOW") == "1" && hist[cls] < 6 {
			var diffs []int
			for k := range der {
				if k >= len(seeds[i%len(seeds)]) || der[k] != seeds[i%len(seeds)][k] {
					diffs = append(diffs, k)
				}
			}
			p7, perr := pkcs7.Parse(der)
			var verr error
			if perr == nil {
				verr = p7.Verify()
			}
			if d := os.Getenv("CROSSIMPL_DUMP"); d != "" {
				_ = os.MkdirAll(d, 0o700)
				_ = os.WriteFile(fmt.Sprintf("%s/%s-%d.der", d, strings.ReplaceAll(cls, ":", "_"), i), der, 0o600)
			}
			t.Logf("SAMPLE %s seed=%d len=%d diffs=%v parseErr=%v verifyErr=%v", cls, i%len(seeds), len(der), diffs, perr, verr)
			hist[cls]++
			continue
		}
		hist[cls]++
	}
	t.Logf("cms agreement over %d 1-3-bit-flip mutants: %v", n, hist)
}
