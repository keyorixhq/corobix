// Harness for jwt.Validator.Validate, written from the prepared input file only.
//
// Claims are built from the fuzz input (exp, nbf, iat as numeric dates, issuer,
// subject, audience); the validator options are chosen by a bit mask.
//
// Oracle: no panic; deterministic (two calls agree); a larger leeway never
// turns an accept into a reject; with no options and no exp claim the claims
// validate.
//
// ETHARD2 additions (mutation-health survivors, see ../../../ETHARD2-NOTE.md).
// The relations above never say WHICH claims must be rejected, so a validator
// that skips a check, inverts it or loses an option is invisible. oracle() now
// also compares the result with an independent model written from the doc
// comments of the options (model()): the set of error kinds (errors.Is on
// ErrTokenExpired, ErrTokenNotValidYet, ErrTokenUsedBeforeIssued,
// ErrTokenInvalidAudience/Issuer/Subject, ErrTokenRequiredClaimMissing naming
// the claim, ErrInvalidType, a custom ClaimsValidator error) must equal the
// model's, for claims carried by RegisteredClaims, MapClaims or a type with a
// Validate() method, with and without an injected clock. A fixed table of
// scenarios (boundaries of exp/nbf/iat with and without leeway, wrong claim
// types in MapClaims for every claim, the default clock) runs on every call.
//
// Input mapping (signature and seeds unchanged): mask bits 0-4 as before
// (issuer, subject, audience, exp required, iat); bits 5-6 choose the claims
// carrier (0 RegisteredClaims, 1 MapClaims, 2 MapClaims with a wrong-typed
// claim chosen from the values, 3 type with a Validate method that fails iff
// exp is even); bit 7 switches to WithAllAudiences("aud","aud2") and
// WithNotBeforeRequired. The aud string is split on "," ("" = no audience,
// "@" = the single empty audience).
package h17

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var now = time.Unix(1_700_000_000, 0)

func fixed() time.Time { return now }

// cfg is the validator configuration the oracle works with.
type cfg struct {
	leeway    time.Duration
	fixedTime bool // WithTimeFunc(fixed); otherwise the real clock
	iss, sub  string
	aud       []string
	all       bool
	reqExp    bool
	reqNbf    bool
	iat       bool
}

func (c cfg) options() []jwt.ParserOption {
	o := []jwt.ParserOption{jwt.WithLeeway(c.leeway)}
	if c.fixedTime {
		o = append(o, jwt.WithTimeFunc(fixed))
	}
	if c.iss != "" {
		o = append(o, jwt.WithIssuer(c.iss))
	}
	if c.sub != "" {
		o = append(o, jwt.WithSubject(c.sub))
	}
	if len(c.aud) > 0 {
		if c.all {
			o = append(o, jwt.WithAllAudiences(c.aud...))
		} else {
			o = append(o, jwt.WithAudience(c.aud...))
		}
	}
	if c.reqExp {
		o = append(o, jwt.WithExpirationRequired())
	}
	if c.reqNbf {
		o = append(o, jwt.WithNotBeforeRequired())
	}
	if c.iat {
		o = append(o, jwt.WithIssuedAt())
	}
	return o
}

// opts is the original mapping of mask+leeway to options (unchanged).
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

var errCustom = errors.New("custom validation failed")

// withValidate is a claims type that implements jwt.ClaimsValidator.
type withValidate struct {
	jwt.RegisteredClaims
	fail bool
}

func (w withValidate) Validate() error {
	if w.fail {
		return errCustom
	}
	return nil
}

type validateFn func(c cfg, claims jwt.Claims) error

func realValidate(c cfg, claims jwt.Claims) error {
	return jwt.NewValidator(c.options()...).Validate(claims)
}

func FuzzValidatorValidate(f *testing.F) {
	n := now.Unix()
	f.Add(byte(0), int64(0), int64(0), int64(0), "", "", "", int64(0))
	f.Add(byte(31), n+3600, n-3600, n-3600, "iss", "sub", "aud", int64(0))
	f.Add(byte(8), n-10, int64(0), int64(0), "", "", "", int64(60))
	f.Add(byte(16), int64(0), n+5, n+5, "", "", "", int64(1))
	// ETHARD2: one seed per carrier and per option group, and boundaries.
	for _, carrier := range []byte{0, 1, 2, 3} {
		m := carrier << 5
		f.Add(m|31, n+3600, n-3600, n-3600, "iss", "sub", "aud", int64(0))
		f.Add(m|31, n+3600, n-3600, n-3600, "other", "other", "x", int64(0))
		f.Add(m|31|128, n+3600, n-3600, n-3600, "iss", "sub", "aud,aud2", int64(0))
		f.Add(m|31|128, n+3600, int64(0), n-3600, "iss", "sub", "aud", int64(0))
		f.Add(m|4, int64(0), int64(0), int64(0), "", "", "", int64(0))
		f.Add(m|4, int64(0), int64(0), int64(0), "", "", "@", int64(0))
		f.Add(m|4, int64(0), int64(0), int64(0), "", "", "x,aud", int64(0))
		f.Add(m|3, n, n, n, "iss", "sub", "", int64(0))           // exp == now, nbf == now
		f.Add(m|19, n+1, n+1, n+1, "", "", "", int64(0))          // nbf, iat in the future by 1s
		f.Add(m|19, n+1, n+1, n+1, "", "", "", int64(1))          // ... covered by 1s of leeway
		f.Add(m|8, n-1, int64(0), int64(0), "", "", "", int64(1)) // expired by 1s, leeway 1s: expired (strict)
		f.Add(m|8, n-2, int64(0), int64(0), "", "", "", int64(1))
		f.Add(m|0, int64(0), int64(0), int64(0), "", "", "", int64(0))
		f.Add(m|2, int64(0), int64(0), int64(0), "", "", "", int64(0)) // subject expected but absent
		f.Add(m|1, int64(0), int64(0), int64(0), "", "", "", int64(0)) // issuer expected but absent
	}
	// ETHARD3: carrier 2 (wrong-typed MapClaims value) for each of the six
	// claims, all options on, with WithNotBeforeRequired (bit 7) and without.
	// The first one is the failing input found by crbx-fz health: nbf is the
	// wrong-typed claim and WithNotBeforeRequired is set. iat = n-3602+k picks
	// the claim index k (exp, nbf, iat, aud, iss, sub) in badKey.
	for k := int64(0); k < 6; k++ {
		f.Add(byte(2<<5|31|128), n+3600, n-3600, n-3602+k, "iss", "sub", "aud", int64(0))
		f.Add(byte(2<<5|31), n+3600, n-3600, n-3602+k, "iss", "sub", "aud", int64(0))
	}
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
		if e1 == nil {
			wider := jwt.NewValidator(opts(mask, lw+time.Hour)...)
			if err := wider.Validate(c); err != nil {
				t.Fatalf("accepted with leeway %v but rejected with more: %v", lw, err)
			}
		}
		if err := oracle(realValidate, mask, exp, nbf, iat, iss, sub, aud, leewaySec); err != nil {
			t.Fatal(err)
		}
	})
}

// ---- model ----

// fields are the claim values of one scenario.
type fields struct {
	exp, nbf, iat int64 // 0 = absent
	iss, sub      string
	aud           []string // nil = absent
}

// verdict is the set of expectations of the model.
type verdict struct {
	expired, notYet, usedBefore bool
	badAud, badIss, badSub      bool
	missing                     map[string]bool // claim names reported as required-but-missing
	custom                      bool
	badType                     bool
}

func (v verdict) none() bool {
	return !v.expired && !v.notYet && !v.usedBefore && !v.badAud && !v.badIss && !v.badSub && len(v.missing) == 0 && !v.custom && !v.badType
}

// model is the documented behaviour of the validator for well-typed claims.
// nowS is the validator's clock in unix seconds.
func model(c cfg, f fields, nowS int64, custom bool) verdict {
	v := verdict{missing: map[string]bool{}, custom: custom}
	lw := int64(c.leeway / time.Second)
	// exp: valid while now < exp + leeway
	if f.exp != 0 {
		v.expired = !(nowS < f.exp+lw)
	} else if c.reqExp {
		v.missing["exp"] = true
	}
	// nbf: valid once now >= nbf - leeway
	if f.nbf != 0 {
		v.notYet = nowS < f.nbf-lw
	} else if c.reqNbf {
		v.missing["nbf"] = true
	}
	// iat: only checked when enabled; valid once now >= iat - leeway
	if c.iat && f.iat != 0 {
		v.usedBefore = nowS < f.iat-lw
	}
	// audience: only when expected; an empty list or the single empty string is "missing"
	if len(c.aud) > 0 {
		if len(f.aud) == 0 || len(f.aud) == 1 && f.aud[0] == "" {
			v.missing["aud"] = true
		} else if !c.all {
			ok := false
			for _, a := range f.aud {
				for _, w := range c.aud {
					if a == w {
						ok = true
					}
				}
			}
			v.badAud = !ok
		} else {
			for _, w := range c.aud {
				found := false
				for _, a := range f.aud {
					if a == w {
						found = true
					}
				}
				if !found {
					v.badAud = true
				}
			}
		}
	}
	if c.iss != "" {
		if f.iss == "" {
			v.missing["iss"] = true
		} else {
			v.badIss = f.iss != c.iss
		}
	}
	if c.sub != "" {
		if f.sub == "" {
			v.missing["sub"] = true
		} else {
			v.badSub = f.sub != c.sub
		}
	}
	return v
}

// check compares err with the verdict, kind by kind.
func check(what string, err error, v verdict) error {
	is := func(target error) bool { return errors.Is(err, target) }
	type kc struct {
		name string
		got  bool
		want bool
	}
	anyMissing := len(v.missing) > 0
	for _, k := range []kc{
		{"ErrTokenExpired", is(jwt.ErrTokenExpired), v.expired},
		{"ErrTokenNotValidYet", is(jwt.ErrTokenNotValidYet), v.notYet},
		{"ErrTokenUsedBeforeIssued", is(jwt.ErrTokenUsedBeforeIssued), v.usedBefore},
		{"ErrTokenInvalidAudience", is(jwt.ErrTokenInvalidAudience), v.badAud},
		{"ErrTokenInvalidIssuer", is(jwt.ErrTokenInvalidIssuer), v.badIss},
		{"ErrTokenInvalidSubject", is(jwt.ErrTokenInvalidSubject), v.badSub},
		{"ErrTokenRequiredClaimMissing", is(jwt.ErrTokenRequiredClaimMissing), anyMissing},
		{"custom ClaimsValidator error", is(errCustom), v.custom},
		{"ErrInvalidType", is(jwt.ErrInvalidType), v.badType},
	} {
		if k.got != k.want {
			return fmt.Errorf("%s: %s = %v, want %v (err: %v)", what, k.name, k.got, k.want, err)
		}
	}
	for _, name := range []string{"exp", "nbf", "aud", "iss", "sub"} {
		if err != nil && strings.Contains(err.Error(), name+" claim is required") != v.missing[name] {
			return fmt.Errorf("%s: %q claim-is-required report = %v, want %v (err: %v)", what, name, !v.missing[name], v.missing[name], err)
		}
	}
	if (err == nil) != v.none() {
		return fmt.Errorf("%s: err=%v but the model expects accept=%v", what, err, v.none())
	}
	return nil
}

func mapOf(f fields) jwt.MapClaims {
	m := jwt.MapClaims{}
	if f.exp != 0 {
		m["exp"] = float64(f.exp)
	}
	if f.nbf != 0 {
		m["nbf"] = float64(f.nbf)
	}
	if f.iat != 0 {
		m["iat"] = float64(f.iat)
	}
	if f.iss != "" {
		m["iss"] = f.iss
	}
	if f.sub != "" {
		m["sub"] = f.sub
	}
	if f.aud != nil {
		m["aud"] = f.aud
	}
	return m
}

func regOf(f fields) jwt.RegisteredClaims {
	return jwt.RegisteredClaims{
		ExpiresAt: date(f.exp), NotBefore: date(f.nbf), IssuedAt: date(f.iat),
		Issuer: f.iss, Subject: f.sub, Audience: jwt.ClaimStrings(f.aud),
	}
}

var claimKeys = []string{"exp", "nbf", "iat", "aud", "iss", "sub"}

// badKey chooses the claim that carries the wrong type in carrier 2.
func badKey(exp, nbf, iat int64) string {
	return claimKeys[uint64(exp^nbf^iat)%uint64(len(claimKeys))]
}

// oracle returns the first violated expectation.
func oracle(validate validateFn, mask byte, exp, nbf, iat int64, iss, sub, aud string, leewaySec int64) error {
	lw := time.Duration(leewaySec) * time.Second
	// ---- main scenario, from the fuzz input ----
	c := cfg{leeway: lw, fixedTime: true, reqExp: mask&8 != 0, iat: mask&16 != 0}
	if mask&1 != 0 {
		c.iss = "iss"
	}
	if mask&2 != 0 {
		c.sub = "sub"
	}
	if mask&4 != 0 {
		c.aud = []string{"aud"}
	}
	if mask&128 != 0 {
		c.aud = []string{"aud", "aud2"}
		c.all = true
		c.reqNbf = true
	}
	f := fields{exp: exp, nbf: nbf, iat: iat, iss: iss, sub: sub}
	switch aud {
	case "":
	case "@":
		f.aud = []string{""}
	default:
		f.aud = strings.Split(aud, ",")
	}
	carrier := (mask >> 5) & 3
	var claims jwt.Claims
	custom := false
	badTypeKey := ""
	switch carrier {
	case 0:
		claims = regOf(f)
	case 1:
		claims = mapOf(f)
	case 2:
		badTypeKey = badKey(exp, nbf, iat)
	default:
		custom = exp&1 == 0
		claims = withValidate{RegisteredClaims: regOf(f), fail: custom}
	}
	if carrier == 2 {
		if e := wrongTyped(validate, c, f, badTypeKey); e != nil {
			return e
		}
	} else if e := check(fmt.Sprintf("carrier %d", carrier), validate(c, claims), model(c, f, now.Unix(), custom)); e != nil {
		return e
	}

	// ---- fixed scenarios (independent of the fuzz bytes) ----
	return fixedScenarios(validate)
}

// wrongTyped validates MapClaims built from f in which the claim key holds a
// value of a wrong JSON type, and compares the result with the model.
//
// Derived from validator.go (v5.4.0): Validate runs every check independently
// (no short circuit) and each verifyX calls the getter first and returns its
// error before it looks at the value, so a getter error (ErrInvalidType)
// REPLACES the "required claim missing" outcome of that
// claim. The claim is read when: exp and nbf always (required or not), iat
// only with WithIssuedAt, aud/iss/sub only when expected. A read, wrong-typed
// claim therefore never counts as missing, whatever Required option is set
// (exp: WithExpirationRequired, nbf: WithNotBeforeRequired; aud/iss/sub:
// being expected makes them required). All other claims are judged as usual.
func wrongTyped(validate validateFn, c cfg, f fields, key string) error {
	m := mapOf(f)
	m[key] = true // wrong JSON type for every getter
	err := validate(c, m)
	read := map[string]bool{"exp": true, "nbf": true, "iat": c.iat, "aud": len(c.aud) > 0, "iss": c.iss != "", "sub": c.sub != ""}[key]
	f2 := f
	c2 := c
	switch key {
	case "exp":
		f2.exp = 0
	case "nbf":
		f2.nbf = 0
	case "iat":
		f2.iat = 0
	case "aud":
		f2.aud = nil
	case "iss":
		f2.iss = ""
	case "sub":
		f2.sub = ""
	}
	if read {
		// the getter error replaces the claim's verdict: do not let the model
		// judge the unusable claim as missing
		switch key {
		case "exp":
			c2.reqExp = false
		case "nbf":
			c2.reqNbf = false
		case "aud":
			c2.aud = nil
		case "iss":
			c2.iss = ""
		case "sub":
			c2.sub = ""
		}
	}
	v := model(c2, f2, now.Unix(), false)
	v.badType = read
	return check("MapClaims with wrong-typed "+key, err, v)
}

func fixedScenarios(validate validateFn) error {
	n := now.Unix()
	base := cfg{fixedTime: true}
	run := func(what string, c cfg, claims jwt.Claims, f fields, custom bool) error {
		return check(what, validate(c, claims), model(c, f, n, custom))
	}
	both := func(what string, c cfg, f fields) error {
		if err := run(what+" [registered]", c, regOf(f), f, false); err != nil {
			return err
		}
		return run(what+" [map]", c, mapOf(f), f, false)
	}
	// boundaries of exp / nbf / iat, with and without leeway
	for _, lw := range []time.Duration{0, time.Second, 2 * time.Second, time.Hour} {
		for _, d := range []int64{-3601, -2, -1, 0, 1, 2, 3601} {
			c := base
			c.leeway = lw
			c.iat = true
			f := fields{exp: n + d, nbf: n + d, iat: n + d}
			if err := both(fmt.Sprintf("time claims at now%+d leeway %v", d, lw), c, f); err != nil {
				return err
			}
			c.reqExp, c.reqNbf = true, true
			if err := both(fmt.Sprintf("required time claims at now%+d leeway %v", d, lw), c, f); err != nil {
				return err
			}
			// iat is ignored unless WithIssuedAt
			c.iat = false
			if err := both("iat ignored", c, fields{iat: n + d}); err != nil {
				return err
			}
		}
	}
	// absent claims: required or not
	for _, c := range []cfg{base, {fixedTime: true, reqExp: true}, {fixedTime: true, reqNbf: true}, {fixedTime: true, reqExp: true, reqNbf: true, iat: true}} {
		if err := both("absent time claims", c, fields{}); err != nil {
			return err
		}
	}
	// issuer / subject: match, mismatch, absent
	for _, c := range []cfg{
		{fixedTime: true, iss: "i"}, {fixedTime: true, sub: "s"}, {fixedTime: true, iss: "i", sub: "s"},
	} {
		for _, f := range []fields{{}, {iss: "i"}, {iss: "x"}, {sub: "s"}, {sub: "x"}, {iss: "i", sub: "s"}, {iss: "x", sub: "x"}} {
			if err := both(fmt.Sprintf("iss/sub expectation %q/%q vs %q/%q", c.iss, c.sub, f.iss, f.sub), c, f); err != nil {
				return err
			}
		}
	}
	// audience: any-of vs all-of, match, partial, none, empty, absent
	audCases := [][]string{nil, {}, {""}, {"a"}, {"b"}, {"a", "b"}, {"b", "a"}, {"a", "x"}, {"x"}, {"x", "y"}, {"", "a"}}
	for _, exp := range [][]string{{"a"}, {"a", "b"}} {
		for _, all := range []bool{false, true} {
			c := cfg{fixedTime: true, aud: exp, all: all}
			for _, a := range audCases {
				f := fields{aud: a}
				if err := both(fmt.Sprintf("audience expected %v all=%v got %v", exp, all, a), c, f); err != nil {
					return err
				}
			}
		}
	}
	// no audience expectation: any audience is accepted
	for _, a := range audCases {
		if err := both(fmt.Sprintf("no audience expectation, got %v", a), base, fields{aud: a}); err != nil {
			return err
		}
	}
	// custom ClaimsValidator: its error is reported, a passing one is not, and
	// claims without the method are untouched
	for _, fail := range []bool{false, true} {
		cl := withValidate{RegisteredClaims: regOf(fields{exp: n + 100}), fail: fail}
		if err := check(fmt.Sprintf("ClaimsValidator fail=%v", fail), validate(base, cl), verdict{custom: fail, missing: map[string]bool{}}); err != nil {
			return err
		}
		// combined with a claims error both are reported
		cl2 := withValidate{RegisteredClaims: regOf(fields{exp: n - 100}), fail: fail}
		if err := check(fmt.Sprintf("ClaimsValidator fail=%v + expired", fail), validate(base, cl2), verdict{expired: true, custom: fail, missing: map[string]bool{}}); err != nil {
			return err
		}
	}
	// wrong claim types in MapClaims: reported (and nothing else) when the
	// validator reads the claim; ignored when it does not
	type bad struct {
		key  string
		c    cfg
		read bool
	}
	for _, b := range []bad{
		{"exp", base, true}, {"nbf", base, true},
		{"iat", cfg{fixedTime: true, iat: true}, true}, {"iat", base, false},
		{"aud", cfg{fixedTime: true, aud: []string{"a"}}, true}, {"aud", base, false},
		{"iss", cfg{fixedTime: true, iss: "i"}, true}, {"iss", base, false},
		{"sub", cfg{fixedTime: true, sub: "s"}, true}, {"sub", base, false},
	} {
		// a string is a valid type for aud, iss and sub; a number is not valid for iss/sub
		vals := []any{true, "text", []int{1}}
		if b.key == "aud" || b.key == "iss" || b.key == "sub" {
			vals = []any{true, []int{1}}
		}
		for _, val := range vals {
			m := jwt.MapClaims{b.key: val}
			err := validate(b.c, m)
			v := verdict{missing: map[string]bool{}, badType: b.read}
			if e := check(fmt.Sprintf("MapClaims %s=%T read=%v", b.key, val, b.read), err, v); e != nil {
				return e
			}
		}
	}
	// the injected clock is used; without one the real clock is
	real := time.Now()
	rc := cfg{}
	for _, d := range []time.Duration{-time.Hour, time.Hour} {
		f := fields{exp: real.Add(d).Unix(), nbf: real.Add(-d).Unix(), iat: real.Add(-d).Unix()}
		rc.iat = true
		want := model(rc, f, real.Unix(), false)
		for what, cl := range map[string]jwt.Claims{"registered": regOf(f), "map": mapOf(f)} {
			if err := check("real clock, "+what+fmt.Sprintf(" d=%v", d), validate(rc, cl), want); err != nil {
				return err
			}
		}
	}
	return nil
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

// ---- planted bugs ----

// drop removes every sub-error matching target from a joined error.
func drop(err error, targets ...error) error {
	if err == nil {
		return nil
	}
	u, ok := err.(interface{ Unwrap() []error })
	if !ok {
		for _, t := range targets {
			if errors.Is(err, t) {
				return nil
			}
		}
		return err
	}
	var keep []error
	for _, e := range u.Unwrap() {
		match := false
		for _, t := range targets {
			if errors.Is(e, t) {
				match = true
			}
		}
		if !match {
			keep = append(keep, e)
		}
	}
	if len(keep) == 0 {
		return nil
	}
	return errors.Join(keep...)
}

func plantedBugs() map[string]validateFn {
	filter := func(targets ...error) validateFn {
		return func(c cfg, cl jwt.Claims) error { return drop(realValidate(c, cl), targets...) }
	}
	tweak := func(f func(c *cfg)) validateFn {
		return func(c cfg, cl jwt.Claims) error { f(&c); return realValidate(c, cl) }
	}
	return map[string]validateFn{
		"drop-expired":       filter(jwt.ErrTokenExpired),
		"drop-not-before":    filter(jwt.ErrTokenNotValidYet),
		"drop-issued-at":     filter(jwt.ErrTokenUsedBeforeIssued),
		"drop-audience":      filter(jwt.ErrTokenInvalidAudience),
		"drop-issuer":        filter(jwt.ErrTokenInvalidIssuer),
		"drop-subject":       filter(jwt.ErrTokenInvalidSubject),
		"drop-required":      filter(jwt.ErrTokenRequiredClaimMissing),
		"drop-custom":        filter(errCustom),
		"drop-getter-errors": filter(jwt.ErrInvalidType),
		"ignore-leeway":      tweak(func(c *cfg) { c.leeway = 0 }),
		"real-clock":         tweak(func(c *cfg) { c.fixedTime = false }),
		"drop-audience-opt":  tweak(func(c *cfg) { c.aud = nil }),
		"any-instead-of-all": tweak(func(c *cfg) { c.all = false }),
		"all-instead-of-any": tweak(func(c *cfg) { c.all = len(c.aud) > 0 }),
		"drop-issuer-opt":    tweak(func(c *cfg) { c.iss = "" }),
		"drop-subject-opt":   tweak(func(c *cfg) { c.sub = "" }),
		"drop-iat-opt":       tweak(func(c *cfg) { c.iat = false }),
		"always-iat":         tweak(func(c *cfg) { c.iat = true }),
		"drop-exp-required":  tweak(func(c *cfg) { c.reqExp = false }),
		"drop-nbf-required":  tweak(func(c *cfg) { c.reqNbf = false }),
		"wrong-kind-expired": func(c cfg, cl jwt.Claims) error {
			err := realValidate(c, cl)
			if errors.Is(err, jwt.ErrTokenExpired) {
				return errors.New("planted: some other failure")
			}
			return err
		},
		"spurious-error": func(c cfg, cl jwt.Claims) error {
			err := realValidate(c, cl)
			if err == nil && c.iss != "" {
				return errors.New("planted")
			}
			return err
		},
		// strict vs non-strict comparison at the boundary of exp
		"exp-inclusive": func(c cfg, cl jwt.Claims) error {
			c.leeway += time.Second
			return drop(realValidate(c, cl), jwt.ErrTokenNotValidYet, jwt.ErrTokenUsedBeforeIssued)
		},
	}
}

func TestPositiveControl_ValidatorOracle(t *testing.T) {
	n := now.Unix()
	type in struct {
		mask          byte
		exp, nbf, iat int64
		iss, sub, aud string
		leeway        int64
	}
	var inputs []in
	for _, carrier := range []byte{0, 1, 2, 3} {
		m := carrier << 5
		inputs = append(inputs,
			in{m | 31, n + 3600, n - 3600, n - 3600, "iss", "sub", "aud", 0},
			in{m | 31, n + 3600, n - 3600, n - 3600, "other", "other", "x", 0},
			in{m | 31 | 128, n + 3600, n - 3600, n - 3600, "iss", "sub", "aud,aud2", 0},
			in{m | 4, 0, 0, 0, "", "", "@", 0},
			in{m | 3, n, n, n, "iss", "sub", "", 0},
			in{m | 19, n + 1, n + 1, n + 1, "", "", "", 1},
			in{m | 8, n - 1, 0, 0, "", "", "", 1},
		)
	}
	for _, i := range inputs {
		if err := oracle(realValidate, i.mask, i.exp, i.nbf, i.iat, i.iss, i.sub, i.aud, i.leeway); err != nil {
			t.Fatalf("oracle fails on the unchanged library for %+v: %v", i, err)
		}
	}
	for name, bug := range plantedBugs() {
		caught := false
		for _, i := range inputs {
			if oracle(bug, i.mask, i.exp, i.nbf, i.iat, i.iss, i.sub, i.aud, i.leeway) != nil {
				caught = true
				break
			}
		}
		if !caught {
			t.Errorf("planted bug %q not caught by the oracle", name)
		}
	}
}

// TestSeedsCoverEveryWrongTypedClaim pins the claim choice of the ETHARD3 seeds.
func TestSeedsCoverEveryWrongTypedClaim(t *testing.T) {
	n := now.Unix()
	for k := int64(0); k < 6; k++ {
		if got := badKey(n+3600, n-3600, n-3602+k); got != claimKeys[k] {
			t.Fatalf("seed k=%d selects %q, want %q", k, got, claimKeys[k])
		}
	}
}

// TestWrongTypedClaims pins what Validator.Validate does with a wrong-typed
// MapClaims value, for each of the six claims and every combination of the
// options that make a claim read or required (exp-required, nbf-required, iat,
// issuer, subject, audience any/all). Expectations come from validator.go and
// map_claims.go (v5.4.0), see wrongTyped; here they are also stated directly:
//   - a claim the validator reads yields ErrInvalidType (Validator.Validate
//     does not add ErrTokenInvalidClaims, only the Parser does) and never
//     "<claim> claim is required", even when the claim is required;
//   - a claim it does not read has no effect;
//   - the other claims are still judged (no short circuit): an absent expected
//     audience still gives ErrTokenRequiredClaimMissing for aud only.
func TestWrongTypedClaims(t *testing.T) {
	n := now.Unix()
	full := fields{exp: n + 3600, nbf: n - 3600, iat: n - 3600, iss: "iss", sub: "sub", aud: []string{"aud", "aud2"}}
	for bits := 0; bits < 1<<7; bits++ {
		c := cfg{fixedTime: true, reqExp: bits&1 != 0, reqNbf: bits&2 != 0, iat: bits&4 != 0}
		if bits&8 != 0 {
			c.iss = "iss"
		}
		if bits&16 != 0 {
			c.sub = "sub"
		}
		if bits&32 != 0 {
			c.aud = []string{"aud", "aud2"}
			c.all = bits&64 != 0
		} else if bits&64 != 0 {
			continue // "all" without an audience is the same as without
		}
		for _, key := range claimKeys {
			for name, f := range map[string]fields{"full": full, "empty": {}, "other-bad": {iss: "x", sub: "x", aud: []string{"x"}, exp: n - 10, nbf: n + 10, iat: n + 10}} {
				if err := wrongTyped(realValidate, c, f, key); err != nil {
					t.Fatalf("bits=%#x key=%s fields=%s: %v", bits, key, name, err)
				}
			}
		}
	}
	// direct statements, independent of the model
	req := cfg{fixedTime: true, reqExp: true, reqNbf: true, iat: true, iss: "iss", sub: "sub", aud: []string{"aud"}}
	for _, key := range claimKeys {
		m := mapOf(full)
		m[key] = true
		err := realValidate(req, m)
		if !errors.Is(err, jwt.ErrInvalidType) {
			t.Errorf("%s: want ErrInvalidType, got %v", key, err)
		}
		if errors.Is(err, jwt.ErrTokenRequiredClaimMissing) || strings.Contains(err.Error(), "claim is required") {
			t.Errorf("%s: a wrong-typed claim must not be reported as missing: %v", key, err)
		}
	}
	// the failing case of the first measurement: wrong-typed nbf with
	// WithNotBeforeRequired and an audience that does not match
	m := mapOf(fields{exp: n + 3600, iat: n - 3600, iss: "iss", sub: "sub", aud: []string{"aud"}})
	m["nbf"] = true
	err := realValidate(cfg{fixedTime: true, reqNbf: true, aud: []string{"aud", "aud2"}, all: true}, m)
	if !errors.Is(err, jwt.ErrInvalidType) || !errors.Is(err, jwt.ErrTokenInvalidAudience) || errors.Is(err, jwt.ErrTokenRequiredClaimMissing) {
		t.Errorf("nbf wrong type + required + bad audience: got %v", err)
	}
}
