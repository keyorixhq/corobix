package adapter

// Stdlib crypto, the primitives Keyorix wraps. Where the implementation differs per
// architecture or switch (AES-NI/ARMv8, SHA extensions, bigmod, nistec P-256 assembly,
// edwards25519 field, `purego`, GODEBUG cpu.*), the answer must not.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"
	"time"
)

var (
	adxRSA  *rsa.PrivateKey
	adxEd   = ed25519.NewKeyFromSeed(make([]byte, 32))
	adxECDK = map[string]elliptic.Curve{"p256": elliptic.P256(), "p384": elliptic.P384(), "p521": elliptic.P521()}
)

func init() {
	blk, _ := pem.Decode([]byte(adxRSAPEM))
	k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		panic(err)
	}
	adxRSA = k

	b := func(name string, seeds func(testing.TB) [][]byte, fn func([]byte, *AdxD)) {
		AdxRegister(name, seeds, fn)
		AdxFramed(name)
	}
	fr := func(in []byte, n int) [][]byte {
		f := AdxFrames(in)
		for len(f) < n {
			f = append(f, nil)
		}
		return f
	}
	seed1 := func(tb testing.TB) [][]byte {
		return [][]byte{{}, []byte("abc"), []byte("The quick brown fox jumps over the lazy dog"), make([]byte, 200)}
	}

	b("std-hash", seed1, func(in []byte, d *AdxD) {
		s1, s256, s512, s512t := sha1.Sum(in), sha256.Sum256(in), sha512.Sum512(in), sha512.Sum512_256(in)
		d.Bytes("sha1", s1[:])
		d.Bytes("sha256", s256[:])
		d.Bytes("sha512", s512[:])
		d.Bytes("sha512/256", s512t[:])
		s3 := sha3.Sum256(in)
		d.Bytes("sha3-256", s3[:])
		sh := sha3.NewSHAKE128()
		sh.Write(in)
		o := make([]byte, 40)
		sh.Read(o)
		d.Bytes("shake128", o)
		m := hmac.New(sha256.New, in)
		m.Write([]byte("msg"))
		d.Bytes("hmac", m.Sum(nil))
		if len(in) <= 64 {
			dk, err := pbkdf2.Key(sha256.New, string(in), []byte("salt-salt"), 300, 40)
			d.Err("pbkdf2", err)
			d.Bytes("pbkdf2", dk)
		}
	})

	b("std-aes", func(tb testing.TB) [][]byte {
		k := make([]byte, 32)
		return [][]byte{adxFrame([][]byte{k, make([]byte, 12), []byte("aad"), []byte("plaintext of some length 0123456789")}),
			adxFrame([][]byte{k[:16], make([]byte, 12), nil, make([]byte, 64)}),
			adxFrame([][]byte{k[:24], make([]byte, 12), []byte("a"), make([]byte, 33)})}
	}, func(in []byte, d *AdxD) {
		f := fr(in, 4)
		key, nonce, aad, data := f[0], f[1], f[2], f[3]
		blk, err := aes.NewCipher(key)
		d.Err("new", err)
		if err != nil {
			return
		}
		d.Deep()
		if gcm, err := cipher.NewGCM(blk); err == nil && len(nonce) == gcm.NonceSize() {
			d.Bytes("gcm-seal", gcm.Seal(nil, nonce, data, aad))
			pt, err := gcm.Open(nil, nonce, data, aad)
			d.Err("gcm-open", err)
			d.Bytes("gcm-open", pt)
		}
		if len(nonce) == 16 || len(nonce) == 12 {
			iv := append(append([]byte(nil), nonce...), make([]byte, 16-len(nonce))...)
			ks := make([]byte, len(data))
			cipher.NewCTR(blk, iv).XORKeyStream(ks, data)
			d.Bytes("ctr", ks)
			if len(data)%16 == 0 && len(data) > 0 {
				out := make([]byte, len(data))
				cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, data)
				d.Bytes("cbc-enc", out)
				back := make([]byte, len(data))
				cipher.NewCBCDecrypter(blk, iv).CryptBlocks(back, data)
				d.Bytes("cbc-dec", back)
			}
		}
		if len(data) >= 16 {
			o := make([]byte, 16)
			blk.Encrypt(o, data)
			d.Bytes("block-enc", o)
			blk.Decrypt(o, data)
			d.Bytes("block-dec", o)
		}
	})

	b("std-ecdh", func(tb testing.TB) [][]byte {
		var o [][]byte
		for _, c := range []struct {
			n string
			c ecdh.Curve
		}{{"x25519", ecdh.X25519()}, {"p256", ecdh.P256()}, {"p384", ecdh.P384()}, {"p521", ecdh.P521()}} {
			k, err := c.c.GenerateKey(adxZeroRand{})
			if err != nil {
				tb.Fatal(err)
			}
			o = append(o, adxFrame([][]byte{[]byte(c.n), k.PublicKey().Bytes()}))
		}
		return o
	}, func(in []byte, d *AdxD) {
		f := fr(in, 2)
		var c ecdh.Curve
		switch string(f[0]) {
		case "x25519":
			c = ecdh.X25519()
		case "p256":
			c = ecdh.P256()
		case "p384":
			c = ecdh.P384()
		case "p521":
			c = ecdh.P521()
		default:
			d.Str("curve", "unknown")
			return
		}
		scalar := make([]byte, 66)
		for i := range scalar {
			scalar[i] = byte(i*7 + 3)
		}
		sz := map[string]int{"x25519": 32, "p256": 32, "p384": 48, "p521": 66}[string(f[0])]
		priv, err := c.NewPrivateKey(scalar[:sz])
		d.Err("priv", err)
		if err != nil {
			return
		}
		d.Bytes("pub", priv.PublicKey().Bytes())
		peer, err := c.NewPublicKey(f[1])
		d.Err("peer", err)
		if err != nil {
			return
		}
		d.Deep()
		sec, err := priv.ECDH(peer)
		d.Err("ecdh", err)
		d.Bytes("secret", sec)
	})

	b("std-rsa", func(tb testing.TB) [][]byte {
		var o [][]byte
		for _, m := range []string{"hello", "", "message to sign"} {
			h := sha256.Sum256([]byte(m))
			sig, err := rsa.SignPKCS1v15(nil, adxRSA, 5, h[:]) // crypto.SHA256 == 5
			if err != nil {
				tb.Fatal(err)
			}
			o = append(o, adxFrame([][]byte{[]byte(m), sig}))
		}
		return o
	}, func(in []byte, d *AdxD) {
		f := fr(in, 2)
		h := sha256.Sum256(f[0])
		sig, err := rsa.SignPKCS1v15(nil, adxRSA, 5, h[:])
		d.Err("sign", err)
		d.Bytes("sig", sig)
		d.Err("verify", rsa.VerifyPKCS1v15(&adxRSA.PublicKey, 5, h[:], f[1]))
		d.Err("verify-pss", rsa.VerifyPSS(&adxRSA.PublicKey, 5, h[:], f[1], nil))
		pt, err := rsa.DecryptPKCS1v15(nil, adxRSA, f[1])
		d.Err("dec1v15", err)
		d.Bytes("dec1v15", pt)
		if len(f[1]) > 0 && len(f[1]) <= 256 {
			pt, err = rsa.DecryptOAEP(sha256.New(), nil, adxRSA, f[1], nil)
			d.Err("oaep", err)
			d.Bytes("oaep", pt)
		}
	})

	b("std-ecdsa", func(tb testing.TB) [][]byte {
		var o [][]byte
		for name, c := range adxECDK {
			sc := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			x, y := c.ScalarBaseMult(sc)
			k := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: c, X: x, Y: y}, D: new(big.Int).SetBytes(sc)}
			h := sha256.Sum256([]byte("m"))
			sig, err := ecdsa.SignASN1(adxZeroRand{}, k, h[:])
			if err != nil {
				tb.Fatal(err)
			}
			o = append(o, adxFrame([][]byte{[]byte(name), []byte("m"), sig}))
		}
		return o
	}, func(in []byte, d *AdxD) {
		f := fr(in, 3)
		c := adxECDK[string(f[0])]
		if c == nil {
			d.Str("curve", "unknown")
			return
		}
		x, y := c.ScalarBaseMult([]byte{1, 2, 3, 4, 5, 6, 7, 8})
		d.Str("pub", x.Text(16)+","+y.Text(16))
		pub := &ecdsa.PublicKey{Curve: c, X: x, Y: y}
		h := sha256.Sum256(f[1])
		d.Bool("verify", ecdsa.VerifyASN1(pub, h[:], f[2]))
		var r, s big.Int
		r.SetBytes(f[2])
		s.SetBytes(f[1])
		d.Str("rs", fmt.Sprint(r.BitLen(), s.BitLen()))
	})

	b("std-ed25519", func(tb testing.TB) [][]byte {
		var o [][]byte
		for _, m := range []string{"", "m", "a longer message"} {
			o = append(o, adxFrame([][]byte{[]byte(m), ed25519.Sign(adxEd, []byte(m))}))
		}
		return o
	}, func(in []byte, d *AdxD) {
		f := fr(in, 2)
		d.Bytes("sig", ed25519.Sign(adxEd, f[0]))
		d.Bytes("pub", adxEd.Public().(ed25519.PublicKey))
		d.Bool("verify", ed25519.Verify(adxEd.Public().(ed25519.PublicKey), f[0], f[1]))
		d.Err("verifyopts", ed25519.VerifyWithOptions(adxEd.Public().(ed25519.PublicKey), f[0], f[1], &ed25519.Options{Hash: 0}))
	})

	b("std-x509", func(tb testing.TB) [][]byte {
		pk, _ := x509.MarshalPKIXPublicKey(&adxRSA.PublicKey)
		p8, _ := x509.MarshalPKCS8PrivateKey(adxRSA)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "archdiff"},
			NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(1900000000, 0)}
		cert, err := x509.CreateCertificate(adxZeroRand{}, tmpl, tmpl, &adxRSA.PublicKey, adxRSA)
		if err != nil {
			tb.Fatal(err)
		}
		return [][]byte{pk, p8, x509.MarshalPKCS1PrivateKey(adxRSA), cert}
	}, func(in []byte, d *AdxD) {
		if len(in) > 8192 {
			d.Str("skip", "size")
			return
		}
		c, err := x509.ParseCertificate(in)
		d.Err("cert", err)
		if err == nil {
			d.Deep()
			d.Bytes("cert-raw", c.Raw)
			d.Any("cert-subject", c.Subject.String())
			d.Err("cert-selfsig", c.CheckSignatureFrom(c))
		}
		pub, err := x509.ParsePKIXPublicKey(in)
		d.Err("pkix", err)
		if err == nil {
			d.Deep()
			d.Any("pkix", pub)
		}
		k, err := x509.ParsePKCS8PrivateKey(in)
		d.Err("pkcs8", err)
		if err == nil {
			d.Deep()
			d.Str("pkcs8-type", fmt.Sprintf("%T", k))
		}
		k1, err := x509.ParsePKCS1PrivateKey(in)
		d.Err("pkcs1", err)
		if err == nil {
			d.Deep()
			d.Any("pkcs1-n", k1.N.Text(16))
		}
		ek, err := x509.ParseECPrivateKey(in)
		d.Err("ec", err)
		if err == nil {
			d.Deep()
			d.Any("ec-d", ek.D.Text(16))
		}
	})
}

// adxZeroRand is a deterministic byte source for seed generation only.
type adxZeroRand struct{}

func (adxZeroRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i*13 + 5)
	}
	return len(p), nil
}
