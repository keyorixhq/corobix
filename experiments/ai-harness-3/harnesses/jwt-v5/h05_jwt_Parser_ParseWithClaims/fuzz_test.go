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
//
// ETHARD2 additions (mutation-health survivors, see ../../../ETHARD2-NOTE.md).
// The oracle above only inspects successes, so a parser that wrongly REJECTS,
// loses an option, fills the claims wrongly or reports the wrong error kind is
// invisible to it. oracle() therefore also checks, for every input and for the
// claims type chosen by the first byte: tokens the harness signs itself (all
// methods) MUST parse with the documented fields and the passed claims object
// filled; a table of malformed tokens (segment count, header/claims/signature
// base64, header/claims JSON, missing / non-string / unknown alg) must fail with
// the documented kind AND message; WithValidMethods, WithIssuer,
// WithoutClaimsValidation, WithJSONNumber parsers behave as documented;
// expired / forged / keyfunc-error / nil-keyfunc / VerificationKeySet cases
// fail with the right errors.Is kind. TestPositiveControl_*Oracle plants known
// defects in wrappers and requires the oracle to flag each one.
package h05

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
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
	// second, unrelated keys: "wrong key" candidates for VerificationKeySet.
	rsaK2    *rsa.PrivateKey
	ecK2     *ecdsa.PrivateKey
	edPub2   ed25519.PublicKey
	hmacKey2 = []byte("some-other-hmac-key-0123456789")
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
		if rsaK2, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if ecK2, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
		if edPub2, _, err = ed25519.GenerateKey(rand.Reader); err != nil {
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
	// ETHARD2: constructed-case seeds. The oracle signs its own tokens; the
	// token part only needs to be non-empty (its first byte picks the method).
	// One seed per claims type x method, plus every malformed-table shape.
	for sel := byte(0); sel < 4; sel++ {
		for i := range allMethods {
			f.Add([]byte{sel, byte(i), 's'})
		}
	}
	for _, m := range malformed() {
		f.Add(append([]byte{0}, m.raw...))
	}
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
		} else {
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
		}
		if err := oracle(realParse, data); err != nil {
			t.Fatal(err)
		}
	})
}

// parseFn is the seam the positive control uses to plant bugs. kind names the
// parser configuration: "default", "methods" (WithValidMethods HS256), "issuer"
// (WithIssuer "want"), "skipclaims" (WithoutClaimsValidation), "jsonnumber"
// (WithJSONNumber).
type parseFn func(kind, raw string, claims jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error)

func parserFor(kind string) *jwt.Parser {
	switch kind {
	case "methods":
		return jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	case "issuer":
		return jwt.NewParser(jwt.WithIssuer("want"))
	case "skipclaims":
		return jwt.NewParser(jwt.WithoutClaimsValidation())
	case "jsonnumber":
		return jwt.NewParser(jwt.WithJSONNumber())
	}
	return jwt.NewParser()
}

func realParse(kind, raw string, claims jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
	return parserFor(kind).ParseWithClaims(raw, claims, kf)
}

var allMethods = []jwt.SigningMethod{jwt.SigningMethodHS256, jwt.SigningMethodHS384, jwt.SigningMethodHS512,
	jwt.SigningMethodRS256, jwt.SigningMethodPS256, jwt.SigningMethodES256, jwt.SigningMethodEdDSA}

func wrongKey(m jwt.SigningMethod) any {
	switch m.(type) {
	case *jwt.SigningMethodHMAC:
		return hmacKey2
	case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS:
		return &rsaK2.PublicKey
	case *jwt.SigningMethodECDSA:
		return &ecK2.PublicKey
	}
	return edPub2
}

func keySetFunc(keys func(t *jwt.Token) []jwt.VerificationKey) jwt.Keyfunc {
	return func(t *jwt.Token) (any, error) { return jwt.VerificationKeySet{Keys: keys(t)}, nil }
}

func sign(m jwt.SigningMethod, claims jwt.MapClaims) (string, error) {
	return jwt.NewWithClaims(m, claims).SignedString(signKey(m))
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

type bad struct {
	name string
	raw  string
	kind error
	msg  string
}

// malformed lists tokens that are not parseable, with the documented error
// kind and the message the library gives (the message text is the library's
// own; it is checked so that a dropped explanation is noticed).
func malformed() []bad {
	hdr := b64(`{"alg":"HS256","typ":"JWT"}`)
	return []bad{
		{"no dot", "abc", jwt.ErrTokenMalformed, "invalid number of segments"},
		{"one dot", "a.b", jwt.ErrTokenMalformed, "invalid number of segments"},
		{"three dots", "a.b.c.d", jwt.ErrTokenMalformed, "invalid number of segments"},
		{"empty", "", jwt.ErrTokenMalformed, "invalid number of segments"},
		{"header not base64", "!!!." + b64("{}") + ".sig", jwt.ErrTokenMalformed, "could not base64 decode header"},
		{"header not json", b64("notjson") + "." + b64("{}") + ".sig", jwt.ErrTokenMalformed, "could not JSON decode header"},
		{"header json array", b64("[]") + "." + b64("{}") + ".sig", jwt.ErrTokenMalformed, "could not JSON decode header"},
		{"claims not base64", hdr + ".!!!.sig", jwt.ErrTokenMalformed, "could not base64 decode claim"},
		{"claims not json", hdr + "." + b64("notjson") + ".sig", jwt.ErrTokenMalformed, "could not JSON decode claim"},
		{"alg missing", b64(`{}`) + "." + b64("{}") + ".sig", jwt.ErrTokenUnverifiable, "signing method (alg) is unspecified"},
		{"alg not a string", b64(`{"alg":5}`) + "." + b64("{}") + ".sig", jwt.ErrTokenUnverifiable, "signing method (alg) is unspecified"},
		{"alg unknown", b64(`{"alg":"FOO"}`) + "." + b64("{}") + ".sig", jwt.ErrTokenUnverifiable, "signing method (alg) is unavailable"},
		{"signature not base64", hdr + "." + b64("{}") + ".!!!", jwt.ErrTokenMalformed, "could not base64 decode signature"},
	}
}

// claimsOfKind returns fresh claims; sel%4: MapClaims, *RegisteredClaims,
// *custom, nil.
func claimsOfKind(sel byte) jwt.Claims { return newClaims(sel) }

// oracle returns the first violated expectation. data[0] picks the claims
// type, data[1:] is the token string (as in the fuzz target).
func oracle(parse parseFn, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	sel := data[0]
	raw := string(data[1:])
	// ---- original oracle (unchanged semantics) ----
	claims := newClaims(sel)
	tok, err := parse("default", raw, claims, verifyKey)
	if err != nil {
		if tok != nil && tok.Valid {
			return fmt.Errorf("error %v but token.Valid", err)
		}
	} else {
		if tok == nil || !tok.Valid {
			return fmt.Errorf("nil error but token %v", tok)
		}
		if tok.Method == nil || tok.Method.Alg() == "none" {
			return fmt.Errorf("accepted token with method %v", tok.Method)
		}
		if reflect.TypeOf(tok.Claims) != reflect.TypeOf(claims) {
			return fmt.Errorf("claims type changed: passed %T got %T", claims, tok.Claims)
		}
		parts := strings.Split(raw, ".")
		if len(parts) != 3 {
			return fmt.Errorf("accepted token with %d parts", len(parts))
		}
		key, _ := verifyKey(tok)
		if err := tok.Method.Verify(parts[0]+"."+parts[1], tok.Signature, key); err != nil {
			return fmt.Errorf("accepted token whose signature does not verify: %v", err)
		}
	}
	defOK := err == nil && tok != nil && tok.Valid

	// ---- (a) WithValidMethods(HS256) against the default parser ----
	rt, rerr := parse("methods", raw, newClaims(sel), verifyKey)
	if rerr == nil {
		if !defOK {
			return fmt.Errorf("WithValidMethods accepted what the default parser rejected")
		}
		if rt == nil || rt.Method == nil || rt.Method.Alg() != "HS256" {
			return fmt.Errorf("WithValidMethods(HS256) accepted %v", rt)
		}
	} else if defOK {
		if tok.Method.Alg() == "HS256" {
			return fmt.Errorf("HS256 token accepted by default but rejected under WithValidMethods(HS256): %v", rerr)
		}
		if !errors.Is(rerr, jwt.ErrTokenSignatureInvalid) {
			return fmt.Errorf("method %s outside the allowed set: want ErrTokenSignatureInvalid, got %v", tok.Method.Alg(), rerr)
		}
	}

	// ---- (b) no keyfunc: never verifies; Unverifiable on a well-formed token ----
	nt, nerr := parse("default", raw, newClaims(sel), nil)
	if nerr == nil || (nt != nil && nt.Valid) {
		return fmt.Errorf("nil keyfunc yielded success: %v", nt)
	}
	if !errors.Is(nerr, jwt.ErrTokenMalformed) && !errors.Is(nerr, jwt.ErrTokenUnverifiable) {
		return fmt.Errorf("nil keyfunc: unexpected error kind %v", nerr)
	}
	if defOK && !errors.Is(nerr, jwt.ErrTokenUnverifiable) {
		return fmt.Errorf("nil keyfunc on a well-formed token: want ErrTokenUnverifiable, got %v", nerr)
	}

	// ---- (c) malformed table: documented kind and message, never Valid ----
	for _, m := range malformed() {
		for _, kind := range []string{"default", "jsonnumber"} {
			mt, merr := parse(kind, m.raw, jwt.MapClaims{}, verifyKey)
			if merr == nil || !errors.Is(merr, m.kind) || !strings.Contains(merr.Error(), m.msg) || (mt != nil && mt.Valid) {
				return fmt.Errorf("malformed token %q (%s parser): want %v / %q, got %v", m.name, kind, m.kind, m.msg, merr)
			}
			// the error text starts with the kind (documented newError format)
			if !strings.HasPrefix(merr.Error(), m.kind.Error()+": ") {
				return fmt.Errorf("malformed token %q: error %q does not start with %q", m.name, merr, m.kind)
			}
		}
	}

	// ---- (d) tokens the harness signs itself: independent expectation ----
	m := allMethods[0]
	if len(raw) > 0 {
		m = allMethods[int(raw[0])%len(allMethods)]
	}
	far := time.Now().Add(1000 * time.Hour).Unix()
	body := jwt.MapClaims{"n": len(raw), "exp": far, "iss": "want", "scope": "r", "aud": []string{"a"}}
	s, serr := sign(m, body)
	if serr != nil {
		return fmt.Errorf("harness could not sign: %v", serr)
	}
	ct := sel % 4
	if ct == 3 {
		// nil claims cannot hold the decoded claims: documented as a JSON decode failure
		nt, nerr := parse("default", s, nil, verifyKey)
		if nerr == nil || !errors.Is(nerr, jwt.ErrTokenMalformed) || (nt != nil && nt.Valid) {
			return fmt.Errorf("nil claims: want ErrTokenMalformed, got %v", nerr)
		}
		ct = 0
	}
	cl := claimsOfKind(ct)
	gt, gerr := parse("default", s, cl, verifyKey)
	if gerr != nil || gt == nil || !gt.Valid {
		return fmt.Errorf("self-signed %s token rejected (claims %T): %v", m.Alg(), cl, gerr)
	}
	if gt.Raw != s || gt.Method.Alg() != m.Alg() || gt.Header["alg"] != m.Alg() || len(gt.Signature) == 0 {
		return fmt.Errorf("parsed token fields wrong: raw=%v alg=%v hdr=%v siglen=%d", gt.Raw == s, gt.Method.Alg(), gt.Header["alg"], len(gt.Signature))
	}
	if err := filled("default", cl, gt, len(raw), far, false); err != nil {
		return err
	}
	// WithJSONNumber: numbers of MapClaims are json.Number; other types unaffected
	jcl := claimsOfKind(ct)
	jt, jerr := parse("jsonnumber", s, jcl, verifyKey)
	if jerr != nil || jt == nil || !jt.Valid {
		return fmt.Errorf("self-signed token rejected under WithJSONNumber: %v", jerr)
	}
	if err := filled("jsonnumber", jcl, jt, len(raw), far, true); err != nil {
		return err
	}
	// restriction: HS256 passes, everything else is ErrTokenSignatureInvalid
	mt, merr := parse("methods", s, claimsOfKind(ct), verifyKey)
	if m.Alg() == "HS256" {
		if merr != nil || mt == nil || !mt.Valid {
			return fmt.Errorf("HS256 rejected under WithValidMethods(HS256): %v", merr)
		}
	} else if merr == nil || !errors.Is(merr, jwt.ErrTokenSignatureInvalid) || (mt != nil && mt.Valid) {
		return fmt.Errorf("%s accepted/miskinded under WithValidMethods(HS256): %v", m.Alg(), merr)
	}
	// issuer: matching passes, mismatching is ErrTokenInvalidIssuer(+InvalidClaims)
	if it, ierr := parse("issuer", s, claimsOfKind(ct), verifyKey); ierr != nil || it == nil || !it.Valid {
		return fmt.Errorf("matching issuer rejected: %v", ierr)
	}
	badIss, _ := sign(m, jwt.MapClaims{"exp": far, "iss": "other"})
	if it, ierr := parse("issuer", badIss, claimsOfKind(ct), verifyKey); ierr == nil || !errors.Is(ierr, jwt.ErrTokenInvalidIssuer) || !errors.Is(ierr, jwt.ErrTokenInvalidClaims) || (it != nil && it.Valid) {
		return fmt.Errorf("wrong issuer not rejected as invalid issuer: %v", ierr)
	}
	// expired: kind Expired+InvalidClaims, token returned not Valid; accepted when
	// claims validation is documented as skipped
	exp, _ := sign(m, jwt.MapClaims{"exp": 1})
	if et, eerr := parse("default", exp, claimsOfKind(ct), verifyKey); eerr == nil || !errors.Is(eerr, jwt.ErrTokenExpired) || !errors.Is(eerr, jwt.ErrTokenInvalidClaims) || et == nil || et.Valid {
		return fmt.Errorf("expired token not rejected as expired: %v", eerr)
	}
	if st, serr := parse("skipclaims", exp, claimsOfKind(ct), verifyKey); serr != nil || st == nil || !st.Valid {
		return fmt.Errorf("WithoutClaimsValidation rejected an expired token: %v", serr)
	}
	// the skip option must not skip the signature check
	sp := strings.Split(s, ".")
	forged := sp[0] + "." + b64(`{"n":-1,"exp":`+fmt.Sprint(far)+`}`) + "." + sp[2]
	if ft, ferr := parse("default", forged, claimsOfKind(ct), verifyKey); ferr == nil || !errors.Is(ferr, jwt.ErrTokenSignatureInvalid) || (ft != nil && ft.Valid) {
		return fmt.Errorf("forged payload not rejected as signature-invalid: %v", ferr)
	}
	if ft, ferr := parse("skipclaims", forged, claimsOfKind(ct), verifyKey); ferr == nil || !errors.Is(ferr, jwt.ErrTokenSignatureInvalid) || (ft != nil && ft.Valid) {
		return fmt.Errorf("forged payload accepted under WithoutClaimsValidation: %v", ferr)
	}
	// keyfunc failure surfaces as ErrTokenUnverifiable wrapping the cause
	boom := errors.New("boom")
	if kt, kerr := parse("default", s, claimsOfKind(ct), func(*jwt.Token) (any, error) { return nil, boom }); kerr == nil || !errors.Is(kerr, jwt.ErrTokenUnverifiable) || !errors.Is(kerr, boom) || (kt != nil && kt.Valid) {
		return fmt.Errorf("keyfunc error not surfaced as unverifiable: %v", kerr)
	}
	// the keyfunc sees the parsed token (header and method) before verification
	var seen *jwt.Token
	var validAtCall bool
	if _, e := parse("default", s, claimsOfKind(ct), func(t *jwt.Token) (any, error) { seen, validAtCall = t, t.Valid; return verifyKey(t) }); e != nil || seen == nil || seen.Method == nil || seen.Method.Alg() != m.Alg() || validAtCall {
		return fmt.Errorf("keyfunc did not receive the parsed, not-yet-valid token: %v", e)
	}
	// nil keyfunc on a good token
	if nt, e := parse("default", s, claimsOfKind(ct), nil); e == nil || !errors.Is(e, jwt.ErrTokenUnverifiable) || (nt != nil && nt.Valid) {
		return fmt.Errorf("nil keyfunc on a good token: want ErrTokenUnverifiable, got %v", e)
	}
	// VerificationKeySet: empty -> unverifiable; [wrong] -> signature invalid;
	// [wrong, right] and [right] -> success.
	if _, e := parse("default", s, claimsOfKind(ct), keySetFunc(func(*jwt.Token) []jwt.VerificationKey { return nil })); e == nil || !errors.Is(e, jwt.ErrTokenUnverifiable) {
		return fmt.Errorf("empty key set: want ErrTokenUnverifiable, got %v", e)
	}
	if kt, e := parse("default", s, claimsOfKind(ct), keySetFunc(func(t *jwt.Token) []jwt.VerificationKey {
		return []jwt.VerificationKey{wrongKey(t.Method)}
	})); e == nil || !errors.Is(e, jwt.ErrTokenSignatureInvalid) || (kt != nil && kt.Valid) {
		return fmt.Errorf("only a wrong key: want ErrTokenSignatureInvalid, got %v", e)
	}
	for name, order := range map[string]func(wrong, right any) []jwt.VerificationKey{
		"[wrong,right]":       func(w, r any) []jwt.VerificationKey { return []jwt.VerificationKey{w, r} },
		"[right]":             func(w, r any) []jwt.VerificationKey { return []jwt.VerificationKey{r} },
		"[wrong,wrong,right]": func(w, r any) []jwt.VerificationKey { return []jwt.VerificationKey{w, w, r} },
		"[right,wrong]":       func(w, r any) []jwt.VerificationKey { return []jwt.VerificationKey{r, w} },
	} {
		order := order
		if kt, e := parse("default", s, claimsOfKind(ct), keySetFunc(func(t *jwt.Token) []jwt.VerificationKey {
			k, _ := verifyKey(t)
			return order(wrongKey(t.Method), k)
		})); e != nil || kt == nil || !kt.Valid {
			return fmt.Errorf("key set %s rejected: %v", name, e)
		}
	}
	return nil
}

// filled checks that the claims object passed in carries the decoded claims.
func filled(what string, passed jwt.Claims, tok *jwt.Token, n int, far int64, jsonNumber bool) error {
	switch c := passed.(type) {
	case jwt.MapClaims:
		if jsonNumber {
			if num, ok := c["n"].(json.Number); !ok || num.String() != fmt.Sprint(n) {
				return fmt.Errorf("%s: MapClaims n = %#v, want json.Number(%d)", what, c["n"], n)
			}
		} else if c["n"] != float64(n) {
			return fmt.Errorf("%s: MapClaims n = %#v, want float64(%d)", what, c["n"], n)
		}
		if c["iss"] != "want" || c["scope"] != "r" {
			return fmt.Errorf("%s: MapClaims not filled: %#v", what, c)
		}
		if tc, ok := tok.Claims.(jwt.MapClaims); !ok || tc["iss"] != "want" {
			return fmt.Errorf("%s: token.Claims is not the filled MapClaims: %#v", what, tok.Claims)
		}
	case *jwt.RegisteredClaims:
		if c.Issuer != "want" || c.ExpiresAt == nil || c.ExpiresAt.Unix() != far || len(c.Audience) != 1 || c.Audience[0] != "a" {
			return fmt.Errorf("%s: RegisteredClaims not filled: %+v", what, c)
		}
		if tok.Claims != jwt.Claims(c) {
			return fmt.Errorf("%s: token.Claims is not the object passed in", what)
		}
	case *custom:
		if c.Issuer != "want" || c.Scope != "r" || c.ExpiresAt == nil {
			return fmt.Errorf("%s: custom claims not filled: %+v", what, c)
		}
		if tok.Claims != jwt.Claims(c) {
			return fmt.Errorf("%s: token.Claims is not the object passed in", what)
		}
	}
	return nil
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

// plantedBugs returns parseFn wrappers, each one a known bug around the real
// parser. The oracle must report every one of them, and none on the real parser.
func plantedBugs() map[string]parseFn {
	return map[string]parseFn{
		"valid-on-error": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(k, raw, c, kf)
			if err != nil && tok != nil {
				tok.Valid = true
			}
			return tok, err
		},
		"ignore-valid-methods": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			if k == "methods" {
				k = "default"
			}
			return realParse(k, raw, c, kf)
		},
		"invert-valid-methods": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			if k != "methods" {
				return realParse(k, raw, c, kf)
			}
			tok, err := realParse("default", raw, c, kf)
			if err == nil && tok.Method.Alg() == "HS256" {
				return tok, fmt.Errorf("planted: %w", jwt.ErrTokenSignatureInvalid)
			}
			return tok, err
		},
		"nil-keyfunc-accepted": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			if kf == nil {
				kf = verifyKey
			}
			return realParse(k, raw, c, kf)
		},
		"reject-after-keyfunc": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(k, raw, c, kf)
			if err == nil {
				tok.Valid = false
				return tok, fmt.Errorf("planted: %w", jwt.ErrTokenUnverifiable)
			}
			return tok, err
		},
		"skip-claims-validation": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			return realParse("skipclaims", raw, c, kf)
		},
		"drop-issuer": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			if k == "issuer" {
				k = "default"
			}
			return realParse(k, raw, c, kf)
		},
		"keyset-first-only": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			if kf == nil {
				return realParse(k, raw, c, kf)
			}
			return realParse(k, raw, c, func(t *jwt.Token) (any, error) {
				v, err := kf(t)
				if ks, ok := v.(jwt.VerificationKeySet); ok && len(ks.Keys) > 1 {
					v = jwt.VerificationKeySet{Keys: ks.Keys[:1]}
				}
				return v, err
			})
		},
		"keyset-last-only": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			if kf == nil {
				return realParse(k, raw, c, kf)
			}
			return realParse(k, raw, c, func(t *jwt.Token) (any, error) {
				v, err := kf(t)
				if ks, ok := v.(jwt.VerificationKeySet); ok && len(ks.Keys) > 1 {
					v = jwt.VerificationKeySet{Keys: ks.Keys[len(ks.Keys)-1:]}
				}
				return v, err
			})
		},
		"empty-keyset-accepted": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			if kf == nil {
				return realParse(k, raw, c, kf)
			}
			tok, err := realParse(k, raw, c, kf)
			if err != nil && errors.Is(err, jwt.ErrTokenUnverifiable) && tok != nil {
				if v, kerr := kf(tok); kerr == nil {
					if ks, ok := v.(jwt.VerificationKeySet); ok && len(ks.Keys) == 0 {
						tok.Valid = true
						return tok, nil
					}
				}
			}
			return tok, err
		},
		"signature-not-checked": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, _, err := parserFor(k).ParseUnverified(raw, c)
			if err != nil || kf == nil {
				return tok, err
			}
			tok.Valid = true
			return tok, nil
		},
		// JSON numbers option ignored
		"json-number-ignored": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			if k == "jsonnumber" {
				k = "default"
			}
			return realParse(k, raw, c, kf)
		},
		// claims object replaced by a fresh one (caller's object not filled)
		"claims-not-filled": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(k, raw, cloneEmpty(c), kf)
			if tok != nil {
				tok.Claims = c
			}
			return tok, err
		},
		// malformed tokens reported as unverifiable
		"malformed-wrong-kind": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(k, raw, c, kf)
			if err != nil && errors.Is(err, jwt.ErrTokenMalformed) {
				return tok, fmt.Errorf("%w: %s", jwt.ErrTokenUnverifiable, "planted")
			}
			return tok, err
		},
		// explanatory message dropped from the error text
		"message-dropped": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(k, raw, c, kf)
			if err != nil {
				return tok, bare{err}
			}
			return tok, nil
		},
		// a malformed header is tolerated
		"bad-header-tolerated": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(k, raw, c, kf)
			if err != nil && strings.Contains(err.Error(), "decode header") {
				return tok, nil
			}
			return tok, err
		},
		// unknown / missing alg accepted as success
		"unknown-alg-tolerated": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(k, raw, c, kf)
			if err != nil && strings.Contains(err.Error(), "signing method (alg)") {
				return tok, nil
			}
			return tok, err
		},
		// the keyfunc is not given the token's method (called with a bare token)
		"keyfunc-gets-empty-token": func(k, raw string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			if kf == nil {
				return realParse(k, raw, c, kf)
			}
			return realParse(k, raw, c, func(t *jwt.Token) (any, error) {
				return kf(&jwt.Token{})
			})
		},
	}
}

// bare keeps the kind but loses the explanation.
type bare struct{ inner error }

func (b bare) Error() string { return strings.SplitN(b.inner.Error(), ": ", 2)[0] }
func (b bare) Unwrap() error { return b.inner }

func cloneEmpty(c jwt.Claims) jwt.Claims {
	switch c.(type) {
	case jwt.MapClaims:
		return jwt.MapClaims{}
	case *jwt.RegisteredClaims:
		return &jwt.RegisteredClaims{}
	case *custom:
		return &custom{}
	}
	return c
}

func TestPositiveControl_JWTParserParseWithClaimsOracle(t *testing.T) {
	setup()
	var inputs [][]byte
	for sel := byte(0); sel < 4; sel++ {
		for i, m := range allMethods {
			s, err := sign(m, jwt.MapClaims{"sub": "a", "exp": time.Now().Add(time.Hour).Unix()})
			if err != nil {
				t.Fatal(err)
			}
			inputs = append(inputs, append([]byte{sel}, s...), []byte{sel, byte(i), 's'})
		}
	}
	for _, m := range malformed() {
		inputs = append(inputs, append([]byte{0}, m.raw...))
	}
	inputs = append(inputs, []byte{3, 'a', '.', 'b', '.', 'c'}, []byte{0})
	for _, in := range inputs {
		if err := oracle(realParse, in); err != nil {
			t.Fatalf("oracle fails on the unchanged library for %.30q: %v", in, err)
		}
	}
	for name, bug := range plantedBugs() {
		caught := false
		for _, in := range inputs {
			if err := oracle(bug, in); err != nil {
				caught = true
				break
			}
		}
		if !caught {
			t.Errorf("planted bug %q not caught by the oracle", name)
		}
	}
}
