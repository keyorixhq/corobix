// Harness for jwt.Validator.Validate (AI-HARNESS-4: stronger oracle).
//
// AI-HARNESS-3 compared two calls with each other and a wider leeway with a
// narrower one, so a validator that accepted everything passed. This version
// states, claim by claim and from the documented rules, which error classes
// Validate must report, and compares that set exactly with what errors.Is
// finds in the result (in both directions, so a missing and an extra error
// both fail):
//
//   - exp: expired when now >= exp+leeway; missing is an error only with
//     WithExpirationRequired;
//   - nbf: not valid yet when now < nbf-leeway; missing is an error only with
//     WithNotBeforeRequired;
//   - iat, only with WithIssuedAt: used before issued when now < iat-leeway;
//   - aud, when an audience is expected: required if the claim is empty, any of
//     the expected ones (WithAudience) or all of them (WithAllAudiences);
//   - iss and sub, when expected: required if empty, otherwise equal;
//   - a claims type with its own Validate() error adds that error.
//
// Nothing here prints the result: a joined error can hold nil entries and its
// Error method panics on them (found while reading AI-HARNESS-3's survivors).
package h17

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const clock = 1_700_000_000

func fixed() time.Time { return time.Unix(clock, 0) }

var errCustom = errors.New("custom claims validation failed")

// vclaims has its own validation, which Validate must call.
type vclaims struct {
	jwt.RegisteredClaims
	bad bool
}

func (c vclaims) Validate() error {
	if c.bad {
		return errCustom
	}
	return nil
}

// mask bits
const (
	mIss    = 1
	mSub    = 2
	mAud    = 4
	mExpReq = 8
	mIat    = 16
	mNbfReq = 32
	mAllAud = 64
	mCustom = 128
)

func opts(mask byte, leeway time.Duration) []jwt.ParserOption {
	o := []jwt.ParserOption{jwt.WithTimeFunc(fixed), jwt.WithLeeway(leeway)}
	if mask&mIss != 0 {
		o = append(o, jwt.WithIssuer("iss"))
	}
	if mask&mSub != 0 {
		o = append(o, jwt.WithSubject("sub"))
	}
	if mask&mAud != 0 {
		if mask&mAllAud != 0 {
			o = append(o, jwt.WithAllAudiences("aud", "aud2"))
		} else {
			o = append(o, jwt.WithAudience("aud", "aud2"))
		}
	}
	if mask&mExpReq != 0 {
		o = append(o, jwt.WithExpirationRequired())
	}
	if mask&mIat != 0 {
		o = append(o, jwt.WithIssuedAt())
	}
	if mask&mNbfReq != 0 {
		o = append(o, jwt.WithNotBeforeRequired())
	}
	return o
}

func date(v int64) *jwt.NumericDate {
	if v == 0 {
		return nil
	}
	return jwt.NewNumericDate(time.Unix(v, 0))
}

type in struct {
	mask          byte
	exp, nbf, iat int64
	iss, sub      string
	audN          byte
	a1, a2        string
	leewaySec     int64
	bad           bool
}

func (c in) claims() jwt.Claims {
	rc := jwt.RegisteredClaims{ExpiresAt: date(c.exp), NotBefore: date(c.nbf), IssuedAt: date(c.iat), Issuer: c.iss, Subject: c.sub}
	switch c.audN % 3 {
	case 1:
		rc.Audience = jwt.ClaimStrings{c.a1}
	case 2:
		rc.Audience = jwt.ClaimStrings{c.a1, c.a2}
	}
	if c.mask&mCustom != 0 {
		return vclaims{RegisteredClaims: rc, bad: c.bad}
	}
	return rc
}

// model returns the set of error classes Validate must report.
func (c in) model() map[error]bool {
	want := map[error]bool{}
	lw := c.leewaySec
	if c.exp == 0 {
		if c.mask&mExpReq != 0 {
			want[jwt.ErrTokenRequiredClaimMissing] = true
		}
	} else if !(clock < c.exp+lw) {
		want[jwt.ErrTokenExpired] = true
	}
	if c.nbf == 0 {
		if c.mask&mNbfReq != 0 {
			want[jwt.ErrTokenRequiredClaimMissing] = true
		}
	} else if clock < c.nbf-lw {
		want[jwt.ErrTokenNotValidYet] = true
	}
	if c.mask&mIat != 0 && c.iat != 0 && clock < c.iat-lw {
		want[jwt.ErrTokenUsedBeforeIssued] = true
	}
	if c.mask&mAud != 0 {
		var aud []string
		switch c.audN % 3 {
		case 1:
			aud = []string{c.a1}
		case 2:
			aud = []string{c.a1, c.a2}
		}
		has := func(s string) bool {
			for _, a := range aud {
				if a == s {
					return true
				}
			}
			return false
		}
		switch {
		case len(aud) == 0 || len(aud) == 1 && aud[0] == "":
			want[jwt.ErrTokenRequiredClaimMissing] = true
		case c.mask&mAllAud != 0:
			if !has("aud") || !has("aud2") {
				want[jwt.ErrTokenInvalidAudience] = true
			}
		default:
			if !has("aud") && !has("aud2") {
				want[jwt.ErrTokenInvalidAudience] = true
			}
		}
	}
	if c.mask&mIss != 0 {
		if c.iss == "" {
			want[jwt.ErrTokenRequiredClaimMissing] = true
		} else if c.iss != "iss" {
			want[jwt.ErrTokenInvalidIssuer] = true
		}
	}
	if c.mask&mSub != 0 {
		if c.sub == "" {
			want[jwt.ErrTokenRequiredClaimMissing] = true
		} else if c.sub != "sub" {
			want[jwt.ErrTokenInvalidSubject] = true
		}
	}
	if c.mask&mCustom != 0 && c.bad {
		want[errCustom] = true
	}
	return want
}

var classes = []error{
	jwt.ErrTokenExpired, jwt.ErrTokenNotValidYet, jwt.ErrTokenUsedBeforeIssued,
	jwt.ErrTokenInvalidAudience, jwt.ErrTokenInvalidIssuer, jwt.ErrTokenInvalidSubject,
	jwt.ErrTokenRequiredClaimMissing, errCustom,
}

// validateFn is jwt.NewValidator(opts...).Validate; the positive control
// passes planted-bug variants through the same oracle.
type validateFn func(o []jwt.ParserOption, c jwt.Claims) error

func realValidate(o []jwt.ParserOption, c jwt.Claims) error {
	return jwt.NewValidator(o...).Validate(c)
}

func check(validate validateFn, c in) error {
	if c.leewaySec < 0 || c.leewaySec > 1<<30 || c.exp > 1<<40 || c.exp < -(1<<40) ||
		c.nbf > 1<<40 || c.nbf < -(1<<40) || c.iat > 1<<40 || c.iat < -(1<<40) {
		return nil
	}
	err := validate(opts(c.mask, time.Duration(c.leewaySec)*time.Second), c.claims())
	want := c.model()
	if (err == nil) != (len(want) == 0) {
		return fmt.Errorf("accept/reject differs from the model (accepted=%v, expected classes %d, input %+v)", err == nil, len(want), c)
	}
	for _, class := range classes {
		if got := errors.Is(err, class); got != want[class] {
			return fmt.Errorf("class %q: reported=%v, expected=%v (input %+v)", class, got, want[class], c)
		}
	}
	return nil
}

func FuzzValidatorValidate(f *testing.F) {
	n := int64(clock)
	seed := func(mask byte, exp, nbf, iat int64, iss, sub string, audN byte, a1, a2 string, lw int64, bad bool) {
		f.Add(mask, exp, nbf, iat, iss, sub, audN, a1, a2, lw, bad)
	}
	seed(0, 0, 0, 0, "", "", 0, "", "", 0, false)
	seed(0x7f, n+3600, n-3600, n-3600, "iss", "sub", 2, "aud", "aud2", 0, false)
	seed(mExpReq, 0, 0, 0, "", "", 0, "", "", 0, false)   // exp required, missing
	seed(mNbfReq, 0, 0, 0, "", "", 0, "", "", 0, false)   // nbf required, missing
	seed(0, n, 0, 0, "", "", 0, "", "", 0, false)         // exp exactly now
	seed(0, n, 0, 0, "", "", 0, "", "", 1, false)         // exp exactly now, leeway 1
	seed(0, n-1, 0, 0, "", "", 0, "", "", 1, false)       // expired, leeway equals the age
	seed(0, n-1, 0, 0, "", "", 0, "", "", 2, false)       // expired, inside the leeway
	seed(0, 0, n, 0, "", "", 0, "", "", 0, false)         // nbf exactly now
	seed(0, 0, n+1, 0, "", "", 0, "", "", 0, false)       // nbf one second ahead
	seed(0, 0, n+1, 0, "", "", 0, "", "", 1, false)       // ... inside the leeway
	seed(0, 0, n+2, 0, "", "", 0, "", "", 1, false)       // ... outside the leeway
	seed(mIat, 0, 0, n, "", "", 0, "", "", 0, false)      // iat exactly now
	seed(mIat, 0, 0, n+1, "", "", 0, "", "", 0, false)    // iat in the future
	seed(mIat, 0, 0, n+1, "", "", 0, "", "", 1, false)    // ... inside the leeway
	seed(0, 0, 0, n+1000, "", "", 0, "", "", 0, false)    // future iat, option off
	seed(mIss, 0, 0, 0, "iss", "", 0, "", "", 0, false)   // right issuer
	seed(mIss, 0, 0, 0, "other", "", 0, "", "", 0, false) // wrong issuer
	seed(mIss, 0, 0, 0, "", "", 0, "", "", 0, false)      // issuer missing
	seed(mSub, 0, 0, 0, "", "sub", 0, "", "", 0, false)   // right subject
	seed(mSub, 0, 0, 0, "", "other", 0, "", "", 0, false) // wrong subject
	seed(mSub, 0, 0, 0, "", "", 0, "", "", 0, false)      // subject missing
	seed(mAud, 0, 0, 0, "", "", 0, "", "", 0, false)      // audience missing
	seed(mAud, 0, 0, 0, "", "", 1, "", "", 0, false)      // audience the empty string
	seed(mAud, 0, 0, 0, "", "", 1, "aud", "", 0, false)   // one of them
	seed(mAud, 0, 0, 0, "", "", 2, "x", "aud2", 0, false) // the second is expected
	seed(mAud, 0, 0, 0, "", "", 2, "x", "y", 0, false)    // none
	seed(mAud|mAllAud, 0, 0, 0, "", "", 1, "aud", "", 0, false)
	seed(mAud|mAllAud, 0, 0, 0, "", "", 2, "aud", "aud2", 0, false)
	seed(mAud|mAllAud, 0, 0, 0, "", "", 2, "aud2", "aud", 0, false)
	seed(mAud|mAllAud, 0, 0, 0, "", "", 2, "aud", "x", 0, false)
	seed(0, 0, 0, 0, "", "", 1, "x", "", 0, false)      // aud claim present, none expected: accepted
	seed(mCustom, 0, 0, 0, "", "", 0, "", "", 0, true)  // own Validate fails
	seed(mCustom, 0, 0, 0, "", "", 0, "", "", 0, false) // own Validate passes
	f.Fuzz(func(t *testing.T, mask byte, exp, nbf, iat int64, iss, sub string, audN byte, a1, a2 string, lw int64, bad bool) {
		c := in{mask, exp, nbf, iat, iss, sub, audN, a1, a2, lw, bad}
		if err := check(realValidate, c); err != nil {
			t.Fatal(err)
		}
		// a larger leeway never turns an accept into a reject
		if c.leewaySec >= 0 && c.leewaySec <= 1<<30 && realValidate(opts(mask, time.Duration(lw)*time.Second), c.claims()) == nil {
			if realValidate(opts(mask, time.Duration(lw+3600)*time.Second), c.claims()) != nil {
				t.Fatalf("accepted with leeway %ds but rejected with more", lw)
			}
		}
	})
}

type hidden struct{ jwt.Claims } // exposes only the jwt.Claims methods

// The oracle must pass the real Validate and must fire on each planted bug.
func TestPositiveControl_ValidatorValidate(t *testing.T) {
	n := int64(clock)
	cases := []in{
		{0, 0, 0, 0, "", "", 0, "", "", 0, false},
		{mExpReq, 0, 0, 0, "", "", 0, "", "", 0, false},
		{mNbfReq, 0, 0, 0, "", "", 0, "", "", 0, false},
		{0, n, 0, 0, "", "", 0, "", "", 0, false},
		{0, n - 1, 0, 0, "", "", 0, "", "", 1, false},
		{0, n - 1, 0, 0, "", "", 0, "", "", 2, false},
		{0, 0, n + 1, 0, "", "", 0, "", "", 0, false},
		{0, 0, n + 1, 0, "", "", 0, "", "", 1, false},
		{0, 0, n + 2, 0, "", "", 0, "", "", 1, false},
		{mIat, 0, 0, n + 1, "", "", 0, "", "", 0, false},
		{mIat, 0, 0, n + 1, "", "", 0, "", "", 1, false},
		{0, 0, 0, n + 1000, "", "", 0, "", "", 0, false},
		{mIss, 0, 0, 0, "iss", "", 0, "", "", 0, false},
		{mIss, 0, 0, 0, "other", "", 0, "", "", 0, false},
		{mIss, 0, 0, 0, "", "", 0, "", "", 0, false},
		{mSub, 0, 0, 0, "", "sub", 0, "", "", 0, false},
		{mSub, 0, 0, 0, "", "other", 0, "", "", 0, false},
		{mSub, 0, 0, 0, "", "", 0, "", "", 0, false},
		{mAud, 0, 0, 0, "", "", 0, "", "", 0, false},
		{mAud, 0, 0, 0, "", "", 1, "", "", 0, false},
		{mAud, 0, 0, 0, "", "", 1, "aud", "", 0, false},
		{mAud, 0, 0, 0, "", "", 2, "x", "aud2", 0, false},
		{mAud, 0, 0, 0, "", "", 2, "x", "y", 0, false},
		{mAud | mAllAud, 0, 0, 0, "", "", 1, "aud", "", 0, false},
		{mAud | mAllAud, 0, 0, 0, "", "", 2, "aud2", "aud", 0, false},
		{0, 0, 0, 0, "", "", 1, "x", "", 0, false},
		{mCustom, 0, 0, 0, "", "", 0, "", "", 0, true},
		{mCustom, 0, 0, 0, "", "", 0, "", "", 0, false},
		{0x7f, n + 3600, n - 3600, n - 3600, "iss", "sub", 2, "aud", "aud2", 0, false},
	}
	run := func(v validateFn) error {
		for _, c := range cases {
			if err := check(v, c); err != nil {
				return err
			}
		}
		return nil
	}
	if err := run(realValidate); err != nil {
		t.Fatalf("oracle rejects the real Validate: %v", err)
	}
	bugs := map[string]validateFn{
		"accepts everything": func([]jwt.ParserOption, jwt.Claims) error { return nil },
		"rejects everything": func([]jwt.ParserOption, jwt.Claims) error { return errors.New("no") },
		"ignores the options": func(o []jwt.ParserOption, c jwt.Claims) error {
			return jwt.NewValidator(jwt.WithTimeFunc(fixed)).Validate(c)
		},
		"ignores the leeway": func(o []jwt.ParserOption, c jwt.Claims) error {
			return jwt.NewValidator(append(o[:1:1], o[2:]...)...).Validate(c)
		},
		"loses the error class": func(o []jwt.ParserOption, c jwt.Claims) error {
			if err := realValidate(o, c); err != nil {
				return errors.New("failed")
			}
			return nil
		},
		"does not call the claims' own Validate": func(o []jwt.ParserOption, c jwt.Claims) error {
			if vc, ok := c.(vclaims); ok {
				c = hidden{vc.RegisteredClaims}
			}
			return realValidate(o, c)
		},
		"reports expiry as not valid yet": func(o []jwt.ParserOption, c jwt.Claims) error {
			err := realValidate(o, c)
			if errors.Is(err, jwt.ErrTokenExpired) {
				return jwt.ErrTokenNotValidYet
			}
			return err
		},
	}
	for name, bug := range bugs {
		if err := run(bug); err == nil {
			t.Errorf("oracle did not notice the planted bug: %s", name)
		}
	}
}
