// Harness for test.MakeSampleToken, written from the prepared input file only.
//
// MakeSampleToken signs claims with a method and key and returns the string;
// it takes no file path. The key is generated here, no disk key loaders are
// used. The input picks the method and supplies the "sub" claim.
//
// Oracle: no panic with a matching key; the result has three parts and parses
// back with the matching verification key to the same subject.
package h13

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	jwttest "github.com/golang-jwt/jwt/v5/test"
)

var (
	once    sync.Once
	rsaK    *rsa.PrivateKey
	ecK     *ecdsa.PrivateKey
	hmacKey = []byte("fuzz-hmac-key-0123456789abcdef")
	methods = []jwt.SigningMethod{jwt.SigningMethodHS256, jwt.SigningMethodHS512, jwt.SigningMethodRS256, jwt.SigningMethodES256}
)

func setup() {
	once.Do(func() {
		var err error
		if rsaK, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if ecK, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
	})
}

func signKey(m jwt.SigningMethod) any {
	switch m.(type) {
	case *jwt.SigningMethodHMAC:
		return hmacKey
	case *jwt.SigningMethodRSA:
		return rsaK
	}
	return ecK
}

func verifyKey(t *jwt.Token) (any, error) {
	switch t.Method.(type) {
	case *jwt.SigningMethodHMAC:
		return hmacKey, nil
	case *jwt.SigningMethodRSA:
		return &rsaK.PublicKey, nil
	case *jwt.SigningMethodECDSA:
		return &ecK.PublicKey, nil
	}
	return nil, errors.New("no key")
}

func FuzzMakeSampleToken(f *testing.F) {
	setup()
	for i := range methods {
		f.Add(byte(i), "alice")
	}
	f.Add(byte(0), "")
	f.Fuzz(func(t *testing.T, m byte, sub string) {
		method := methods[int(m)%len(methods)]
		s := jwttest.MakeSampleToken(jwt.MapClaims{"sub": sub}, method, signKey(method))
		if len(strings.Split(s, ".")) != 3 {
			t.Fatalf("bad shape %q", s)
		}
		tok, err := jwt.NewParser().Parse(s, verifyKey)
		if err != nil || !tok.Valid {
			t.Fatalf("sample token does not verify: %v", err)
		}
		if got, _ := tok.Claims.(jwt.MapClaims)["sub"].(string); got != sub && strings.ToValidUTF8(sub, "�") == sub {
			t.Fatalf("sub changed %q -> %q", sub, got)
		}
	})
}

func TestPositiveControl_MakeSampleToken(t *testing.T) {
	setup()
	s := jwttest.MakeSampleToken(jwt.MapClaims{"sub": "x"}, jwt.SigningMethodHS256, hmacKey)
	if tok, err := jwt.NewParser().Parse(s, verifyKey); err != nil || !tok.Valid {
		t.Fatalf("sample token invalid: %v", err)
	}
}
