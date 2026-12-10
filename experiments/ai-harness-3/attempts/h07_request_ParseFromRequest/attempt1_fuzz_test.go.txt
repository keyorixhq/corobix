// Harness for request.ParseFromRequest, written from the prepared input file
// only.
//
// A request is built from the fuzz input in three shapes: token in the
// Authorization header, in the access_token query, or in a header the extractor
// is told to read. The key callback returns the key matching the signing
// method (HMAC only is signed in the seeds, but the callback covers all).
//
// Differential oracle: ParseFromRequest must accept exactly when the extractor
// returns a string that jwt.Parse accepts. No panic; success implies Valid.
package h07

import (
	"errors"
	"net/http"
	"net/url"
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

func build(shape byte, tok string) (*http.Request, request.Extractor) {
	req, err := http.NewRequest("GET", "http://host/path", nil)
	if err != nil {
		panic(err)
	}
	switch shape % 3 {
	case 0:
		req.Header.Set("Authorization", "Bearer "+tok)
		return req, request.AuthorizationHeaderExtractor
	case 1:
		req.URL.RawQuery = "access_token=" + url.QueryEscape(tok)
		return req, request.ArgumentExtractor{"access_token"}
	}
	req.Header.Set("X-Token", tok)
	return req, request.HeaderExtractor{"X-Token"}
}

func FuzzRequestParseFromRequest(f *testing.F) {
	s, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": time.Now().Add(1000 * time.Hour).Unix()}).SignedString(key)
	for shape := byte(0); shape < 3; shape++ {
		f.Add(shape, s)
	}
	f.Add(byte(0), "")
	f.Add(byte(0), "a.b.c")
	f.Fuzz(func(t *testing.T, shape byte, tok string) {
		req, ex := build(shape, tok)
		got, err := request.ParseFromRequest(req, ex, keyFunc)
		if err == nil && (got == nil || !got.Valid) {
			t.Fatalf("nil error but token %v", got)
		}
		if err != nil && got != nil && got.Valid {
			t.Fatalf("error %v but token.Valid", err)
		}
		s, exErr := ex.ExtractToken(req)
		want := false
		if exErr == nil {
			_, perr := jwt.NewParser().Parse(s, keyFunc)
			want = perr == nil
		}
		if want != (err == nil) {
			t.Fatalf("ParseFromRequest accepted=%v but extractor+Parse accepted=%v (err %v, extract err %v)", err == nil, want, err, exErr)
		}
	})
}

func TestPositiveControl_RequestParseFromRequest(t *testing.T) {
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	req, ex := build(0, s)
	if tok, err := request.ParseFromRequest(req, ex, keyFunc); err != nil || !tok.Valid {
		t.Fatalf("valid request rejected: %v", err)
	}
	req, ex = build(0, s+"x")
	if _, err := request.ParseFromRequest(req, ex, keyFunc); err == nil {
		t.Fatal("tampered token accepted")
	}
}
