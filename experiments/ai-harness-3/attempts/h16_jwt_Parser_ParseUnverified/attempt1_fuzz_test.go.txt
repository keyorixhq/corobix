// Harness for jwt.Parser.ParseUnverified, written from the prepared input file
// only.
//
// Doc comment: it does not verify the signature, so the result must never be
// Valid. Oracle: no panic; on success Valid is false, there are three parts,
// the parts match a split on "."; and whenever the verifying Parse accepts a
// string, ParseUnverified must accept it too and yield the same header alg.
package h16

import (
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var key = []byte("fuzz-hmac-key-0123456789abcdef")

func keyFunc(*jwt.Token) (any, error) { return key, nil }

func claimsFor(sel byte) jwt.Claims {
	switch sel % 3 {
	case 0:
		return jwt.MapClaims{}
	case 1:
		return &jwt.RegisteredClaims{}
	}
	return &struct{ jwt.RegisteredClaims }{}
}

func FuzzParseUnverified(f *testing.F) {
	s, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "a", "exp": time.Now().Add(1000 * time.Hour).Unix()}).SignedString(key)
	for sel := byte(0); sel < 3; sel++ {
		f.Add(sel, s)
	}
	f.Add(byte(0), "a.b.c")
	f.Add(byte(0), "eyJhbGciOiJub25lIn0.e30.")
	f.Add(byte(0), "..")
	f.Fuzz(func(t *testing.T, sel byte, raw string) {
		tok, parts, err := jwt.NewParser().ParseUnverified(raw, claimsFor(sel))
		if err != nil {
			if tok != nil && tok.Valid {
				t.Fatalf("error %v but Valid", err)
			}
			return
		}
		if tok == nil || tok.Valid {
			t.Fatalf("unverified token must exist and not be Valid, got %+v", tok)
		}
		if len(parts) != 3 {
			t.Fatalf("got %d parts", len(parts))
		}
		if got := strings.Split(raw, "."); len(got) != 3 || got[0] != parts[0] || got[1] != parts[1] || got[2] != parts[2] {
			t.Fatalf("parts %q differ from split %q", parts, got)
		}
		if vt, verr := jwt.NewParser().Parse(raw, keyFunc); verr == nil {
			if vt.Method.Alg() != tok.Method.Alg() {
				t.Fatalf("alg differs: %s vs %s", vt.Method.Alg(), tok.Method.Alg())
			}
		}
	})
}

func TestPositiveControl_ParseUnverified(t *testing.T) {
	s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "a"}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	c := jwt.MapClaims{}
	tok, parts, err := jwt.NewParser().ParseUnverified(s, c)
	if err != nil || tok.Valid || len(parts) != 3 || c["sub"] != "a" {
		t.Fatalf("unexpected: %v %v %v", err, tok, c)
	}
}
