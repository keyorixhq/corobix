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
//
// ETHARD1 additions (mutation-health survivors, see ../../../ETHARD1-NOTE.md):
// the oracle above only inspects successes, so a parser that wrongly REJECTS
// is invisible to it. oracle() therefore also checks, per input: (a) a
// WithValidMethods parser against the default one, (b) a nil keyfunc never
// verifies, (c) tokens the harness signs itself with known keys MUST parse
// (liveness), expired ones MUST fail with ErrTokenExpired, a wrong issuer MUST
// fail under WithIssuer, tampered payloads MUST fail with
// ErrTokenSignatureInvalid, a keyfunc error MUST surface as ErrTokenUnverifiable,
// and VerificationKeySet is checked for empty / wrong-first / all-wrong.
package h04

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	once   sync.Once
	rsaK   *rsa.PrivateKey
	ecK    *ecdsa.PrivateKey
	edPub  ed25519.PublicKey
	edPriv ed25519.PrivateKey
	// second, unrelated keys: "wrong key" candidates for VerificationKeySet.
	rsaK2    *rsa.PrivateKey
	ecK2     *ecdsa.PrivateKey
	edPub2   ed25519.PublicKey
	hmacKey2 = []byte("some-other-hmac-key-0123456789")
	hmacKey  = []byte("fuzz-hmac-key-0123456789abcdef")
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
	// Constructed-token seeds need a non-empty first byte to pick a method.
	for i := range allMethods {
		f.Add(string(rune(i)) + "seed")
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if err := oracle(realParse, raw); err != nil {
			t.Fatal(err)
		}
	})
}

// parseFn is the seam the positive control uses to plant bugs. kind names the
// parser configuration the oracle wants: "default", "methods" (WithValidMethods
// HS256), "issuer" (WithIssuer "want"), "skipclaims" (WithoutClaimsValidation).
type parseFn func(kind string, raw string, kf jwt.Keyfunc) (*jwt.Token, error)

func parserFor(kind string) *jwt.Parser {
	switch kind {
	case "methods":
		return jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	case "issuer":
		return jwt.NewParser(jwt.WithIssuer("want"))
	case "skipclaims":
		return jwt.NewParser(jwt.WithoutClaimsValidation())
	}
	return jwt.NewParser()
}

func realParse(kind, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
	return parserFor(kind).Parse(raw, kf)
}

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

var allMethods = []jwt.SigningMethod{jwt.SigningMethodHS256, jwt.SigningMethodHS384, jwt.SigningMethodHS512,
	jwt.SigningMethodRS256, jwt.SigningMethodPS256, jwt.SigningMethodES256, jwt.SigningMethodEdDSA}

func keySetFunc(keys func(t *jwt.Token) []jwt.VerificationKey) jwt.Keyfunc {
	return func(t *jwt.Token) (any, error) { return jwt.VerificationKeySet{Keys: keys(t)}, nil }
}

func sign(m jwt.SigningMethod, claims jwt.MapClaims) (string, error) {
	return jwt.NewWithClaims(m, claims).SignedString(signKey(m))
}

// oracle returns the first violated expectation, nil if none.
func oracle(parse parseFn, raw string) error {
	// ---- original oracle (unchanged semantics) ----
	tok, err := parse("default", raw, verifyKey)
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

	// ---- (a) valid-methods restriction: relation to the default parser ----
	rt, rerr := parse("methods", raw, verifyKey)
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

	// ---- (b) no keyfunc: never verifies, error kind is Malformed/Unverifiable ----
	nt, nerr := parse("default", raw, nil)
	if nerr == nil || (nt != nil && nt.Valid) {
		return fmt.Errorf("nil keyfunc yielded success: %v", nt)
	}
	if !errors.Is(nerr, jwt.ErrTokenMalformed) && !errors.Is(nerr, jwt.ErrTokenUnverifiable) {
		return fmt.Errorf("nil keyfunc: unexpected error kind %v", nerr)
	}
	if defOK && !errors.Is(nerr, jwt.ErrTokenUnverifiable) {
		return fmt.Errorf("nil keyfunc on a well-formed token: want ErrTokenUnverifiable, got %v", nerr)
	}

	// ---- (c) tokens the harness signs itself: independent expectation ----
	m := allMethods[0]
	if len(raw) > 0 {
		m = allMethods[int(raw[0])%len(allMethods)]
	}
	far := time.Now().Add(1000 * time.Hour).Unix()
	s, serr := sign(m, jwt.MapClaims{"n": len(raw), "exp": far, "iss": "want"})
	if serr != nil {
		return fmt.Errorf("harness could not sign: %v", serr)
	}
	gt, gerr := parse("default", s, verifyKey)
	if gerr != nil || gt == nil || !gt.Valid {
		return fmt.Errorf("self-signed %s token rejected: %v", m.Alg(), gerr)
	}
	if gt.Raw != s || gt.Method.Alg() != m.Alg() || gt.Header["alg"] != m.Alg() || len(gt.Signature) == 0 {
		return fmt.Errorf("parsed token fields wrong: raw=%v alg=%v hdr=%v siglen=%d", gt.Raw == s, gt.Method.Alg(), gt.Header["alg"], len(gt.Signature))
	}
	if mc, ok := gt.Claims.(jwt.MapClaims); !ok || mc["n"] != float64(len(raw)) {
		return fmt.Errorf("claims not carried: %#v", gt.Claims)
	}
	// restriction: HS256 passes, everything else is ErrTokenSignatureInvalid
	mt, merr := parse("methods", s, verifyKey)
	if m.Alg() == "HS256" {
		if merr != nil || mt == nil || !mt.Valid {
			return fmt.Errorf("HS256 rejected under WithValidMethods(HS256): %v", merr)
		}
	} else if merr == nil || !errors.Is(merr, jwt.ErrTokenSignatureInvalid) || (mt != nil && mt.Valid) {
		return fmt.Errorf("%s accepted/miskinded under WithValidMethods(HS256): %v", m.Alg(), merr)
	}
	// issuer: matching passes (above, iss=want), mismatching is ErrTokenInvalidIssuer
	if it, ierr := parse("issuer", s, verifyKey); ierr != nil || it == nil || !it.Valid {
		return fmt.Errorf("matching issuer rejected: %v", ierr)
	}
	bad, _ := sign(m, jwt.MapClaims{"exp": far, "iss": "other"})
	if it, ierr := parse("issuer", bad, verifyKey); ierr == nil || !errors.Is(ierr, jwt.ErrTokenInvalidIssuer) || !errors.Is(ierr, jwt.ErrTokenInvalidClaims) || (it != nil && it.Valid) {
		return fmt.Errorf("wrong issuer not rejected as invalid issuer: %v", ierr)
	}
	// expired: rejected by default, kind Expired+InvalidClaims, token returned not Valid;
	// accepted when claims validation is documented as skipped.
	exp, _ := sign(m, jwt.MapClaims{"exp": 1})
	if et, eerr := parse("default", exp, verifyKey); eerr == nil || !errors.Is(eerr, jwt.ErrTokenExpired) || !errors.Is(eerr, jwt.ErrTokenInvalidClaims) || et == nil || et.Valid {
		return fmt.Errorf("expired token not rejected as expired: %v", eerr)
	}
	if st, serr := parse("skipclaims", exp, verifyKey); serr != nil || st == nil || !st.Valid {
		return fmt.Errorf("WithoutClaimsValidation rejected an expired token: %v", serr)
	}
	// tampered payload: signature must fail, kind SignatureInvalid, token not Valid
	sp := strings.Split(s, ".")
	forged := sp[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"n":-1,"exp":`+fmt.Sprint(far)+`}`)) + "." + sp[2]
	if ft, ferr := parse("default", forged, verifyKey); ferr == nil || !errors.Is(ferr, jwt.ErrTokenSignatureInvalid) || (ft != nil && ft.Valid) {
		return fmt.Errorf("forged payload not rejected as signature-invalid: %v", ferr)
	}
	// keyfunc failure surfaces as ErrTokenUnverifiable
	boom := errors.New("boom")
	if kt, kerr := parse("default", s, func(*jwt.Token) (any, error) { return nil, boom }); kerr == nil || !errors.Is(kerr, jwt.ErrTokenUnverifiable) || !errors.Is(kerr, boom) || (kt != nil && kt.Valid) {
		return fmt.Errorf("keyfunc error not surfaced as unverifiable: %v", kerr)
	}
	// VerificationKeySet: empty -> unverifiable; [wrong] -> signature invalid;
	// [wrong, right] and [right] -> success.
	if _, e := parse("default", s, keySetFunc(func(*jwt.Token) []jwt.VerificationKey { return nil })); e == nil || !errors.Is(e, jwt.ErrTokenUnverifiable) {
		return fmt.Errorf("empty key set: want ErrTokenUnverifiable, got %v", e)
	}
	if kt, e := parse("default", s, keySetFunc(func(t *jwt.Token) []jwt.VerificationKey {
		return []jwt.VerificationKey{wrongKey(t.Method)}
	})); e == nil || !errors.Is(e, jwt.ErrTokenSignatureInvalid) || (kt != nil && kt.Valid) {
		return fmt.Errorf("only a wrong key: want ErrTokenSignatureInvalid, got %v", e)
	}
	if kt, e := parse("default", s, keySetFunc(func(t *jwt.Token) []jwt.VerificationKey {
		k, _ := verifyKey(t)
		return []jwt.VerificationKey{wrongKey(t.Method), k}
	})); e != nil || kt == nil || !kt.Valid {
		return fmt.Errorf("[wrong,right] key set rejected: %v", e)
	}
	return nil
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

// plant returns parseFn wrappers, each one a known bug around the real parser.
// The oracle must report every one of them, and none on the real parser.
func plantedBugs() map[string]parseFn {
	return map[string]parseFn{
		// error path marks the token Valid
		"valid-on-error": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(k, raw, kf)
			if err != nil && tok != nil {
				tok.Valid = true
			}
			return tok, err
		},
		// WithValidMethods is ignored
		"ignore-valid-methods": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			if k == "methods" {
				k = "default"
			}
			return realParse(k, raw, kf)
		},
		// WithValidMethods inverted: allows everything except HS256
		"invert-valid-methods": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			if k != "methods" {
				return realParse(k, raw, kf)
			}
			tok, err := realParse("default", raw, kf)
			if err == nil && tok.Method.Alg() == "HS256" {
				return tok, newErr(jwt.ErrTokenSignatureInvalid)
			}
			return tok, err
		},
		// a nil keyfunc falls back to the test key
		"nil-keyfunc-accepted": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			if kf == nil {
				kf = verifyKey
			}
			return realParse(k, raw, kf)
		},
		// keyfunc succeeds but the parser reports an error anyway
		"reject-after-keyfunc": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(k, raw, kf)
			if err == nil {
				tok.Valid = false
				return tok, newErr(jwt.ErrTokenUnverifiable)
			}
			return tok, err
		},
		// claims validation silently skipped everywhere
		"skip-claims-validation": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			return realParse("skipclaims", raw, kf)
		},
		// parser options dropped (issuer ignored)
		"drop-issuer": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			if k == "issuer" {
				k = "default"
			}
			return realParse(k, raw, kf)
		},
		// only the first key of a VerificationKeySet is tried
		"keyset-first-only": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			if kf == nil {
				return realParse(k, raw, kf)
			}
			return realParse(k, raw, func(t *jwt.Token) (any, error) {
				v, err := kf(t)
				if ks, ok := v.(jwt.VerificationKeySet); ok && len(ks.Keys) > 1 {
					v = jwt.VerificationKeySet{Keys: ks.Keys[:1]}
				}
				return v, err
			})
		},
		// an empty key set is treated as "no key needed"
		"empty-keyset-accepted": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			if kf == nil {
				return realParse(k, raw, kf)
			}
			tok, err := realParse(k, raw, kf)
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
		// signature never checked
		"signature-not-checked": func(k, raw string, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, _, err := parserFor(k).ParseUnverified(raw, jwt.MapClaims{})
			if err != nil || kf == nil {
				return tok, err
			}
			tok.Valid = true
			return tok, nil
		},
	}
}

func newErr(kind error) error { return fmt.Errorf("planted: %w", kind) }

func TestPositiveControl_JWTParserParseOracle(t *testing.T) {
	setup()
	var raws []string
	for i, m := range allMethods {
		s, err := sign(m, jwt.MapClaims{"sub": "a", "exp": time.Now().Add(time.Hour).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		raws = append(raws, s, string(rune(i))+"seed")
	}
	raws = append(raws, "a.b.c", "eyJhbGciOiJub25lIn0.e30.", "")
	for _, raw := range raws {
		if err := oracle(realParse, raw); err != nil {
			t.Fatalf("oracle fails on the unchanged library for %.30q: %v", raw, err)
		}
	}
	for name, bug := range plantedBugs() {
		caught := false
		for _, raw := range raws {
			if err := oracle(bug, raw); err != nil {
				caught = true
				break
			}
		}
		if !caught {
			t.Errorf("planted bug %q not caught by the oracle", name)
		}
	}
}
