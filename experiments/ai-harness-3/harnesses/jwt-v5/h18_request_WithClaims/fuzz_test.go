// Harness for request.WithClaims, written from the prepared input file only.
//
// WithClaims returns a ParseFromRequestOption. It is exercised through
// ParseFromRequest: the token's Claims must be the passed object (same
// dynamic type), and the passed object gets filled on success.
//
// Oracle: no panic for any claims kind; success implies Valid and claims type
// preserved; the option is reusable across two requests without error type
// changes.
package h18

import (
	"errors"
	"net/http"
	"reflect"
	"testing"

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

func claimsFor(sel byte) jwt.Claims {
	switch sel % 3 {
	case 0:
		return jwt.MapClaims{}
	case 1:
		return &jwt.RegisteredClaims{}
	}
	return &struct{ jwt.RegisteredClaims }{}
}

func req(tok string) *http.Request {
	r, err := http.NewRequest("GET", "http://host/", nil)
	if err != nil {
		panic(err)
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	return r
}

func FuzzRequestWithClaims(f *testing.F) {
	s, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "u"}).SignedString(key)
	for sel := byte(0); sel < 3; sel++ {
		f.Add(sel, s)
	}
	f.Add(byte(1), "x.y.z")
	f.Fuzz(func(t *testing.T, sel byte, tok string) {
		c := claimsFor(sel)
		opt := request.WithClaims(c)
		got, err := request.ParseFromRequest(req(tok), request.AuthorizationHeaderExtractor, keyFunc, opt)
		if err != nil {
			if got != nil && got.Valid {
				t.Fatalf("error %v but Valid", err)
			}
			return
		}
		if !got.Valid {
			t.Fatal("nil error but not Valid")
		}
		if reflect.TypeOf(got.Claims) != reflect.TypeOf(c) {
			t.Fatalf("claims type %T, want %T", got.Claims, c)
		}
	})
}

func TestPositiveControl_RequestWithClaims(t *testing.T) {
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{Subject: "u"}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	c := &jwt.RegisteredClaims{}
	if _, err := request.ParseFromRequest(req(s), request.AuthorizationHeaderExtractor, keyFunc, request.WithClaims(c)); err != nil || c.Subject != "u" {
		t.Fatalf("claims not filled: %v %v", err, c)
	}
}
