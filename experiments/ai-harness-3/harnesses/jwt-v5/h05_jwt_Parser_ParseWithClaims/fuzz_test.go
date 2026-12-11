// Harness for jwt.Parser.ParseWithClaims, written from the prepared input file
// only.
//
// The first byte of the input picks the Claims implementation (MapClaims,
// *RegisteredClaims, a custom struct embedding RegisteredClaims, and nil, which
// the callers in parser_test.go also pass); the rest is the token string.
// The key callback returns the key type matching the announced signing method.
//
// Oracle: no panic; on success the token is Valid, its Claims is the object
// that was passed in (same dynamic type), the method is not "none", and
// ParseWithClaims agrees with Parse about accept/reject for MapClaims.
package h05

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type custom struct {
	jwt.RegisteredClaims
	Scope string `json:"scope"`
}

var (
	once    sync.Once
	rsaK    *rsa.PrivateKey
	ecK     *ecdsa.PrivateKey
	edPub   ed25519.PublicKey
	edPriv  ed25519.PrivateKey
	hmacKey = []byte("fuzz-hmac-key-0123456789abcdef")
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
		if edPub, edPriv, err = ed25519.GenerateKey(rand.Reader); err != nil {
			panic(err)
		}
	})
}

func verifyKey(t *jwt.Token) (any, error) {
	switch t.Method.(type) {
	case *jwt.SigningMethodHMAC:
		return hmacKey, nil
	case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS:
		return &rsaK.PublicKey, nil
	case *jwt.SigningMethodECDSA:
		return &ecK.PublicKey, nil
	case *jwt.SigningMethodEd25519:
		return edPub, nil
	}
	return nil, errors.New("no key for this method")
}

func signKey(m jwt.SigningMethod) any {
	switch m.(type) {
	case *jwt.SigningMethodHMAC:
		return hmacKey
	case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS:
		return rsaK
	case *jwt.SigningMethodECDSA:
		return ecK
	}
	return edPriv
}

func newClaims(sel byte) jwt.Claims {
	switch sel % 4 {
	case 0:
		return jwt.MapClaims{}
	case 1:
		return &jwt.RegisteredClaims{}
	case 2:
		return &custom{}
	}
	return nil
}

func FuzzJWTParserParseWithClaims(f *testing.F) {
	setup()
	methods := []jwt.SigningMethod{jwt.SigningMethodHS256, jwt.SigningMethodRS256, jwt.SigningMethodES256, jwt.SigningMethodEdDSA}
	for sel := byte(0); sel < 3; sel++ {
		for _, m := range methods {
			c := jwt.MapClaims{"sub": "a", "scope": "r", "aud": []string{"x", "y"}, "exp": time.Now().Add(1000 * time.Hour).Unix()}
			if s, err := jwt.NewWithClaims(m, c).SignedString(signKey(m)); err == nil {
				f.Add(append([]byte{sel}, s...))
			}
		}
	}
	f.Add([]byte{3, 'a', '.', 'b', '.', 'c'})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		raw := string(data[1:])
		claims := newClaims(data[0])
		tok, err := jwt.NewParser().ParseWithClaims(raw, claims, verifyKey)
		if err != nil {
			if tok != nil && tok.Valid {
				t.Fatalf("error %v but token.Valid", err)
			}
			return
		}
		if tok == nil || !tok.Valid {
			t.Fatalf("nil error but token %v", tok)
		}
		if tok.Method == nil || tok.Method.Alg() == "none" {
			t.Fatalf("accepted token with method %v", tok.Method)
		}
		if reflect.TypeOf(tok.Claims) != reflect.TypeOf(claims) {
			t.Fatalf("claims type changed: passed %T got %T", claims, tok.Claims)
		}
		if data[0]%4 == 0 {
			if _, err := jwt.NewParser().Parse(raw, verifyKey); err != nil {
				t.Fatalf("ParseWithClaims(MapClaims) accepted but Parse rejected: %v", err)
			}
		}
	})
}

func TestPositiveControl_JWTParserParseWithClaims(t *testing.T) {
	setup()
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{Subject: "a"}).SignedString(hmacKey)
	if err != nil {
		t.Fatal(err)
	}
	c := &custom{}
	tok, err := jwt.NewParser().ParseWithClaims(s, c, verifyKey)
	if err != nil || reflect.TypeOf(tok.Claims) != reflect.TypeOf(c) || c.Subject != "a" {
		t.Fatalf("custom claims not filled: %v %v", err, c)
	}
}
