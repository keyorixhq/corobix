// Harness for jwt.Token.SignedString, written from the prepared input file only.
//
// The key is `any`; the right dynamic type depends on the signing method and is
// described only in prose. The input picks a method (byte 0), a key kind
// (byte 1: matching key, or a deliberately wrong type) and the payload string.
//
// Oracle: no panic for any method/key pairing; success happens only for a
// matching key type; a successful string has three parts and round-trips: it
// parses and verifies with the matching public key and carries the payload.
package h06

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

	"github.com/golang-jwt/jwt/v5"
)

var (
	once    sync.Once
	rsaK    *rsa.PrivateKey
	ecK     *ecdsa.PrivateKey
	edPub   ed25519.PublicKey
	edPriv  ed25519.PrivateKey
	hmacKey = []byte("fuzz-hmac-key-0123456789abcdef")
	methods = []jwt.SigningMethod{jwt.SigningMethodHS256, jwt.SigningMethodHS384, jwt.SigningMethodHS512,
		jwt.SigningMethodRS256, jwt.SigningMethodPS256, jwt.SigningMethodES256, jwt.SigningMethodEdDSA}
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

// good returns the signing key type that suits m.
func good(m jwt.SigningMethod) any {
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

// kinds: 0 matching key; 1.. wrong or odd key types.
func pick(kind byte, m jwt.SigningMethod) (key any, matching bool) {
	switch kind % 7 {
	case 0:
		return good(m), true
	case 1:
		return nil, false
	case 2:
		return "a string key", false
	case 3:
		return hmacKey, hmacMethod(m)
	case 4:
		return &rsaK.PublicKey, false
	case 5:
		return &ecK.PublicKey, false
	}
	return edPub, false
}

func hmacMethod(m jwt.SigningMethod) bool { _, ok := m.(*jwt.SigningMethodHMAC); return ok }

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
	return nil, errors.New("no key")
}

func FuzzJWTTokenSignedString(f *testing.F) {
	setup()
	for i := range methods {
		f.Add(byte(i), byte(0), "payload")
		f.Add(byte(i), byte(1), "")
		f.Add(byte(i), byte(2), "\x00\xff\"{")
	}
	f.Fuzz(func(t *testing.T, m byte, kind byte, payload string) {
		method := methods[int(m)%len(methods)]
		key, matching := pick(kind, method)
		tok := jwt.NewWithClaims(method, jwt.MapClaims{"p": payload})
		s, err := tok.SignedString(key)
		if err != nil {
			if matching && kind%7 == 0 {
				t.Fatalf("%s with the matching key failed: %v", method.Alg(), err)
			}
			return
		}
		if !matching {
			t.Fatalf("%s signed with a non-matching key %T", method.Alg(), key)
		}
		if len(strings.Split(s, ".")) != 3 {
			t.Fatalf("signed string has wrong shape: %q", s)
		}
		back, err := jwt.NewParser().Parse(s, verifyKey)
		if err != nil || !back.Valid {
			t.Fatalf("round trip failed: %v", err)
		}
		if got, _ := back.Claims.(jwt.MapClaims)["p"].(string); got != payload && strings.ToValidUTF8(payload, "�") == payload {
			t.Fatalf("payload changed: %q -> %q", payload, got)
		}
	})
}

func TestPositiveControl_JWTTokenSignedString(t *testing.T) {
	setup()
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"p": "x"}).SignedString(hmacKey)
	if err != nil || len(strings.Split(s, ".")) != 3 {
		t.Fatalf("good key failed: %v", err)
	}
	if _, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{}).SignedString("not a key"); err == nil {
		t.Fatal("wrong key type accepted")
	}
}
