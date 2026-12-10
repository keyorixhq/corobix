// Harness for jwt.Parser.Parse, written from the prepared input file only.
//
// The key callback returns the key type that matches the signing method the
// token announces (the "any" of Keyfunc is documented only in prose): []byte
// for HMAC, *rsa.PublicKey for RSA and RSA-PSS, *ecdsa.PublicKey for ECDSA,
// ed25519.PublicKey for EdDSA, an error for everything else (so "none" can
// never be accepted).
//
// Oracle: never panics; on success the token is Valid, uses a real signing
// method (not "none"), has three parts, and its signature verifies against the
// key the callback gave; on failure a non-nil token is not Valid.
package h04

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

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

func FuzzJWTParserParse(f *testing.F) {
	setup()
	methods := []jwt.SigningMethod{jwt.SigningMethodHS256, jwt.SigningMethodHS384, jwt.SigningMethodHS512,
		jwt.SigningMethodRS256, jwt.SigningMethodPS256, jwt.SigningMethodES256, jwt.SigningMethodEdDSA}
	for _, m := range methods {
		claims := jwt.MapClaims{"sub": "a", "exp": time.Now().Add(1000 * time.Hour).Unix()}
		if s, err := jwt.NewWithClaims(m, claims).SignedString(signKey(m)); err == nil {
			f.Add(s)
		}
	}
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Fuzz(func(t *testing.T, raw string) {
		tok, err := jwt.NewParser().Parse(raw, verifyKey)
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
		parts := strings.Split(raw, ".")
		if len(parts) != 3 {
			t.Fatalf("accepted token with %d parts", len(parts))
		}
		key, _ := verifyKey(tok)
		if err := tok.Method.Verify(parts[0]+"."+parts[1], tok.Signature, key); err != nil {
			t.Fatalf("accepted token whose signature does not verify: %v", err)
		}
	})
}

func TestPositiveControl_JWTParserParse(t *testing.T) {
	setup()
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "a"}).SignedString(hmacKey)
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := jwt.NewParser().Parse(s, verifyKey); err != nil || !tok.Valid {
		t.Fatalf("valid token rejected: %v", err)
	}
	if _, err := jwt.NewParser().Parse(s[:len(s)-2]+"AA", verifyKey); err == nil {
		t.Fatal("tampered signature accepted")
	}
	if _, err := jwt.NewParser().Parse("eyJhbGciOiJub25lIn0.e30.", verifyKey); err == nil {
		t.Fatal("alg none accepted")
	}
}
