package adapter

// harnesses/libs: JWT parse with a fixed RSA key (RS256 verify = bigmod assembly),
// go-webauthn x/asn1 unmarshal, mattermost xml-roundtrip-validator.

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	xasn1 "github.com/go-webauthn/x/encoding/asn1"
	"github.com/golang-jwt/jwt/v5"
	xrv "github.com/mattermost/xml-roundtrip-validator"
)

func init() {
	blk, _ := pem.Decode([]byte(adxRSAPEM))
	key, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		panic(err)
	}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "PS256", "PS384", "PS512"}),
		jwt.WithExpirationRequired(),
	)
	AdxRegister("jwt-rs256", func(tb testing.TB) [][]byte {
		var o [][]byte
		for _, m := range []jwt.SigningMethod{jwt.SigningMethodRS256, jwt.SigningMethodRS384, jwt.SigningMethodPS256} {
			t := jwt.NewWithClaims(m, jwt.MapClaims{"sub": "x", "exp": 4102444800, "iss": "archdiff", "n": 1.5})
			s, err := t.SignedString(key)
			if err != nil {
				tb.Fatal(err)
			}
			o = append(o, []byte(s))
		}
		return append(o, []byte("a.b.c"), []byte("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0."))
	}, func(in []byte, d *AdxD) {
		if len(in) > 8192 {
			d.Str("skip", "size")
			return
		}
		var claims jwt.MapClaims
		tok, err := parser.ParseWithClaims(string(in), &claims, func(*jwt.Token) (any, error) { return &key.PublicKey, nil })
		d.Err("parse", err)
		d.Any("claims", map[string]any(claims))
		if tok != nil {
			d.Bool("valid", tok.Valid)
			d.Str("alg", tok.Method.Alg())
			d.Deep()
		}
	})
	AdxRegister("webauthn-xasn1", func(tb testing.TB) [][]byte {
		return [][]byte{{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}, {0x02, 0x01, 0x05}, {0x30, 0x00}, {0x13, 0x03, 'a', 'b', 'c'}, {0x17, 0x0d, '2', '4', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z'}}
	}, func(in []byte, d *AdxD) {
		if len(in) > 4096 {
			d.Str("skip", "size")
			return
		}
		var a any
		rest, err := xasn1.Unmarshal(in, &a)
		d.Err("any", err)
		d.Int("rest", int64(len(rest)))
		var ints struct{ A, B int }
		_, err = xasn1.Unmarshal(in, &ints)
		d.Err("ints", err)
		d.Any("ints", ints)
		var raw xasn1.RawValue
		_, err = xasn1.Unmarshal(in, &raw)
		d.Err("raw", err)
		d.Any("raw", raw)
	})
	AdxRegister("xrv-validate", func(tb testing.TB) [][]byte {
		return [][]byte{[]byte(`<a><b x="1">t</b></a>`), []byte(`<a xmlns:p="u"><p:b/></a>`), []byte(`<a><!-- c --><![CDATA[x]]></a>`)}
	}, func(in []byte, d *AdxD) {
		if len(in) > 8192 {
			d.Str("skip", "size")
			return
		}
		err := xrv.Validate(strings.NewReader(string(in)))
		d.Err("validate", err)
		if err == nil {
			d.Deep()
		}
	})
	_ = rsa.PublicKey{}
}
