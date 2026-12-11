// Harness for jwt.Validator.Validate, written from the prepared input file only.
//
// Claims are built from the fuzz input (exp, nbf, iat as numeric dates, issuer,
// subject, audience); the validator options are chosen by a bit mask.
//
// Oracle: no panic; deterministic (two calls agree); a larger leeway never
// turns an accept into a reject; with no options and no exp claim the claims
// validate.
package h17

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var now = time.Unix(1_700_000_000, 0)

func fixed() time.Time { return now }

func opts(mask byte, leeway time.Duration) []jwt.ParserOption {
	o := []jwt.ParserOption{jwt.WithTimeFunc(fixed), jwt.WithLeeway(leeway)}
	if mask&1 != 0 {
		o = append(o, jwt.WithIssuer("iss"))
	}
	if mask&2 != 0 {
		o = append(o, jwt.WithSubject("sub"))
	}
	if mask&4 != 0 {
		o = append(o, jwt.WithAudience("aud"))
	}
	if mask&8 != 0 {
		o = append(o, jwt.WithExpirationRequired())
	}
	if mask&16 != 0 {
		o = append(o, jwt.WithIssuedAt())
	}
	return o
}

func date(v int64) *jwt.NumericDate {
	if v == 0 {
		return nil
	}
	return jwt.NewNumericDate(time.Unix(v, 0))
}

func FuzzValidatorValidate(f *testing.F) {
	n := now.Unix()
	f.Add(byte(0), int64(0), int64(0), int64(0), "", "", "", int64(0))
	f.Add(byte(31), n+3600, n-3600, n-3600, "iss", "sub", "aud", int64(0))
	f.Add(byte(8), n-10, int64(0), int64(0), "", "", "", int64(60))
	f.Add(byte(16), int64(0), n+5, n+5, "", "", "", int64(1))
	f.Fuzz(func(t *testing.T, mask byte, exp, nbf, iat int64, iss, sub, aud string, leewaySec int64) {
		if leewaySec < 0 || leewaySec > 1<<40 || exp > 1<<40 || exp < -(1<<40) || nbf > 1<<40 || nbf < -(1<<40) || iat > 1<<40 || iat < -(1<<40) {
			return
		}
		c := jwt.RegisteredClaims{
			ExpiresAt: date(exp), NotBefore: date(nbf), IssuedAt: date(iat),
			Issuer: iss, Subject: sub,
		}
		if aud != "" {
			c.Audience = jwt.ClaimStrings{aud}
		}
		lw := time.Duration(leewaySec) * time.Second
		v := jwt.NewValidator(opts(mask, lw)...)
		e1 := v.Validate(c)
		e2 := v.Validate(c)
		if (e1 == nil) != (e2 == nil) {
			t.Fatalf("non-deterministic: %v vs %v", e1, e2)
		}
		if e1 != nil {
			return
		}
		wider := jwt.NewValidator(opts(mask, lw+time.Hour)...)
		if err := wider.Validate(c); err != nil {
			t.Fatalf("accepted with leeway %v but rejected with more: %v", lw, err)
		}
	})
}

func TestPositiveControl_ValidatorValidate(t *testing.T) {
	v := jwt.NewValidator(jwt.WithTimeFunc(fixed))
	if err := v.Validate(jwt.RegisteredClaims{}); err != nil {
		t.Fatalf("empty claims rejected: %v", err)
	}
	expired := jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(now.Add(-time.Hour))}
	if err := v.Validate(expired); err == nil {
		t.Fatal("expired claims accepted")
	}
}
