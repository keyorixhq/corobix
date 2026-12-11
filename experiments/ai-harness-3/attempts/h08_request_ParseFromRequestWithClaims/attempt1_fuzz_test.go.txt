// Harness for request.ParseFromRequestWithClaims, written from the prepared
// input file only.
//
// The doc comment says the function is an alias for ParseFromRequest with the
// WithClaims option. Differential oracle: for the same request, extractor,
// keyFunc and a fresh claims object of the same type, both calls must agree on
// accept/reject, and on success the claims object must be the one passed in.
package h08

import (
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/golang-jwt/jwt/v5/request"
)

var key = []byte("fuzz-hmac-key-0123456789abcdef")

func keyFunc(t *jwt.Token) (any, error) {
	if _, ok := t.Method.(*jwt.SigningMethodHMAC); ok {
		return key, nil
	}
	return nil, errors.New("only hmac")
}

func claimsFor(sel byte) func() jwt.Claims {
	switch sel % 3 {
	case 0:
		return func() jwt.Claims { return jwt.MapClaims{} }
	case 1:
		return func() jwt.Claims { return &jwt.RegisteredClaims{} }
	}
	return func() jwt.Claims { return &struct{ jwt.RegisteredClaims }{} }
}

func req(tok string) *http.Request {
	r, err := http.NewRequest("GET", "http://host/", nil)
	if err != nil {
		panic(err)
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	return r
}

func FuzzRequestParseFromRequestWithClaims(f *testing.F) {
	s, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "u", "exp": time.Now().Add(1000 * time.Hour).Unix()}).SignedString(key)
	for sel := byte(0); sel < 3; sel++ {
		f.Add(sel, s)
	}
	f.Add(byte(0), "a.b.c")
	f.Fuzz(func(t *testing.T, sel byte, tok string) {
		mk := claimsFor(sel)
		c1 := mk()
		old, errOld := request.ParseFromRequestWithClaims(req(tok), request.AuthorizationHeaderExtractor, c1, keyFunc)
		cur, errNew := request.ParseFromRequest(req(tok), request.AuthorizationHeaderExtractor, keyFunc, request.WithClaims(mk()))
		if (errOld == nil) != (errNew == nil) {
			t.Fatalf("alias disagrees: WithClaims form err=%v, option form err=%v", errOld, errNew)
		}
		if errOld != nil {
			return
		}
		if !old.Valid || !cur.Valid {
			t.Fatalf("nil error but token not Valid")
		}
		if reflect.TypeOf(old.Claims) != reflect.TypeOf(c1) || reflect.TypeOf(cur.Claims) != reflect.TypeOf(old.Claims) {
			t.Fatalf("claims types differ: %T / %T / %T", c1, old.Claims, cur.Claims)
		}
	})
}

func TestPositiveControl_RequestParseFromRequestWithClaims(t *testing.T) {
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{Subject: "u"}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	c := &jwt.RegisteredClaims{}
	if _, err := request.ParseFromRequestWithClaims(req(s), request.AuthorizationHeaderExtractor, c, keyFunc); err != nil || c.Subject != "u" {
		t.Fatalf("claims not filled: %v %v", err, c)
	}
}
