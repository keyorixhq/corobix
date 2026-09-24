// Research module for github.com/golang-jwt/jwt/v5 (pinned v5.3.1), built on
// top of the existing FuzzJWTParseIDToken harness (fuzz_test.go, same
// package). Existing corpus replay showed 0.0% coverage on every
// claims-validation function (validator.go: verifyExpiresAt, verifyIssuedAt,
// verifyNotBefore, verifyAudience, verifyIssuer, verifySubject) and on
// ecdsa.go/ed25519.go/hmac.go/none.go Verify, because random mutation of a
// raw token string essentially never produces a syntactically valid,
// correctly-signed JWT -- so ParseWithClaims always short-circuits at
// signature verification and never reaches claims validation, and the
// harness's single fixed RSA key means only RS256/PS256-family algorithms
// ever get past the alg type-assertion in the first place.
//
// This file:
//  1. Builds genuinely valid, correctly-signed JWTs across all four
//     algorithm families (RS256, ES256, EdDSA, HS256) via the library's own
//     signing API, with a positive-control test proving each one actually
//     parses+validates.
//  2. Adds FuzzJWTClaimsValidation: a typed-parameter fuzz target that
//     mutates specific CLAIM VALUES (not raw token bytes) before signing, so
//     the resulting token always carries a genuinely valid signature but a
//     deliberately-corrupted claim -- the one combination the old raw-byte
//     harness structurally cannot produce, and the exact input shape needed
//     to exercise validator.go.
//  3. Demonstrates the classic RS256/HS256 algorithm-confusion attack
//     against a naive keyfunc, and the safe (type-checking) keyfunc pattern
//     that defeats it.
//  4. Demonstrates "alg":"none" handling end to end.
//  5. Adversarially probes validator.go's exact-match / any-of / leeway
//     semantics with concrete constructed inputs.
package libsfuzz

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ---------------------------------------------------------------------------
// Multi-algorithm key material, generated once for this research module.
// ---------------------------------------------------------------------------

var (
	researchRSAKey    *rsa.PrivateKey
	researchECKey     *ecdsa.PrivateKey
	researchEdPub     ed25519.PublicKey
	researchEdPriv    ed25519.PrivateKey
	researchHMACKey   []byte
	researchRSAPubPEM []byte // PEM bytes of the RSA public key -- these are
	// exactly what a real deployment would publish/distribute for RS256
	// verification, and are the "secret" the alg-confusion attack (below)
	// abuses as an HMAC key.
)

func init() {
	var err error
	researchRSAKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	researchECKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	researchEdPub, researchEdPriv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	researchHMACKey = []byte("this-is-a-32-byte-long-hmac-secret!")

	pubDER, err := x509.MarshalPKIXPublicKey(&researchRSAKey.PublicKey)
	if err != nil {
		panic(err)
	}
	researchRSAPubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
}

const (
	researchIssuer   = "https://issuer.example.com"
	researchAudience = "https://api.example.com"
	researchSubject  = "user-1234"
)

func baseValidClaims(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"sub": researchSubject,
		"iss": researchIssuer,
		"aud": researchAudience,
		"exp": now.Add(1 * time.Hour).Unix(),
		"iat": now.Unix(),
		"nbf": now.Add(-1 * time.Minute).Unix(),
	}
}

// signWithAlg signs claims using the library's own API, with the real key
// for the requested algorithm family.
func signWithAlg(alg string, claims jwt.MapClaims) (string, error) {
	switch alg {
	case "RS256":
		return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(researchRSAKey)
	case "ES256":
		return jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(researchECKey)
	case "EdDSA":
		return jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(researchEdPriv)
	case "HS256":
		return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(researchHMACKey)
	default:
		return "", fmt.Errorf("unsupported alg %q", alg)
	}
}

// correctKeyfunc is the SAFE pattern: it inspects the concrete type of
// tok.Method (derived from the token's own "alg" header) and only then
// decides which key to return -- so a token whose header claims one
// algorithm can never be verified against a key meant for another.
func correctKeyfunc(tok *jwt.Token) (interface{}, error) {
	switch tok.Method.(type) {
	case *jwt.SigningMethodRSA:
		return &researchRSAKey.PublicKey, nil
	case *jwt.SigningMethodECDSA:
		return &researchECKey.PublicKey, nil
	case *jwt.SigningMethodEd25519:
		return researchEdPub, nil
	case *jwt.SigningMethodHMAC:
		return researchHMACKey, nil
	default:
		return nil, fmt.Errorf("unexpected signing method: %v", tok.Header["alg"])
	}
}

// claimsValidatorParser is configured to actually exercise every
// claims-validation function in validator.go (WithAudience/WithIssuer/
// WithSubject only invoke their respective verify* function when configured
// with a non-empty expectation -- see validator.go's Validate()).
var claimsValidatorParser = jwt.NewParser(
	jwt.WithValidMethods([]string{"RS256", "ES256", "EdDSA", "HS256"}),
	jwt.WithAudience(researchAudience),
	jwt.WithIssuer(researchIssuer),
	jwt.WithSubject(researchSubject),
	jwt.WithExpirationRequired(),
)

// ---------------------------------------------------------------------------
// Step 1: positive controls -- confirm each of the four algorithm families
// genuinely signs AND verifies before trusting any of it as a fuzz seed.
// ---------------------------------------------------------------------------

func TestJWTPositiveControls_AllFourAlgFamilies(t *testing.T) {
	now := time.Now()
	for _, alg := range []string{"RS256", "ES256", "EdDSA", "HS256"} {
		tokStr, err := signWithAlg(alg, baseValidClaims(now))
		if err != nil {
			t.Fatalf("[%s] signing failed: %v", alg, err)
		}
		var claims jwt.MapClaims
		tok, err := claimsValidatorParser.ParseWithClaims(tokStr, &claims, correctKeyfunc)
		if err != nil {
			t.Fatalf("[%s] positive control FAILED to parse+validate: %v (token=%s)", alg, err, tokStr)
		}
		if !tok.Valid {
			t.Fatalf("[%s] token.Valid is false after a successful parse", alg)
		}
		t.Logf("[%s] positive control OK, sub=%v aud=%v iss=%v: token=%s", alg, claims["sub"], claims["aud"], claims["iss"], tokStr)
	}
}

// ---------------------------------------------------------------------------
// Step 3: RS256/HS256 algorithm-confusion attack.
// ---------------------------------------------------------------------------

func TestJWTAlgConfusion_RS256PublicKeyAsHMACSecret(t *testing.T) {
	now := time.Now()
	claims := baseValidClaims(now)

	// The attacker signs a brand-new token with HS256, using the RSA
	// PUBLIC key's PEM bytes (public, widely distributed, exactly what an
	// RS256 verifier is configured with) as the HMAC secret.
	forged, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(researchRSAPubPEM)
	if err != nil {
		t.Fatalf("failed to forge HS256 token over the RSA public key bytes: %v", err)
	}
	t.Logf("forged HS256(RSA-pubkey-PEM) token: %s", forged)

	// VULNERABLE pattern: a key-lookup callback that ignores tok.Method
	// entirely and always returns the RSA public key bytes -- exactly the
	// naive "return the configured key regardless of alg" shape real
	// applications have historically shipped.
	naiveKeyfunc := func(tok *jwt.Token) (interface{}, error) {
		return researchRSAPubPEM, nil
	}
	naiveParser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256", "HS256"}))
	var got jwt.MapClaims
	tok, err := naiveParser.ParseWithClaims(forged, &got, naiveKeyfunc)
	if err == nil && tok.Valid {
		t.Logf("CONFIRMED: forged token ACCEPTED by a naive keyfunc that ignores tok.Method (sub=%v). "+
			"golang-jwt/jwt/v5 itself provides NO protection here -- SigningMethodHMAC.Verify() only "+
			"checks that the supplied key is []byte, it has no way to know that []byte came from an "+
			"RSA public key. Defense against this attack is entirely the CALLER's responsibility.", got["sub"])
	} else {
		t.Errorf("expected the naive keyfunc to be fooled by this attack, but got err=%v valid=%v", err, tok.Valid)
	}

	// SAFE pattern (library-recommended): the keyfunc inspects tok.Method's
	// concrete type before returning any key material.
	safeKeyfunc := func(tok *jwt.Token) (interface{}, error) {
		if _, ok := tok.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", tok.Header["alg"])
		}
		return &researchRSAKey.PublicKey, nil
	}
	safeParser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256", "HS256"}))
	var got2 jwt.MapClaims
	tok2, err2 := safeParser.ParseWithClaims(forged, &got2, safeKeyfunc)
	if err2 != nil {
		t.Logf("type-checking (safe) keyfunc correctly REJECTED the forged token: %v", err2)
	} else {
		t.Errorf("safe keyfunc unexpectedly accepted the forged token, tok.Valid=%v", tok2.Valid)
	}

	// Sanity: the safe keyfunc must still accept a genuine RS256 token.
	genuine, _ := signWithAlg("RS256", baseValidClaims(now))
	var got3 jwt.MapClaims
	tok3, err3 := safeParser.ParseWithClaims(genuine, &got3, safeKeyfunc)
	if err3 != nil || !tok3.Valid {
		t.Errorf("safe keyfunc wrongly rejected a genuine RS256 token: %v", err3)
	} else {
		t.Logf("safe keyfunc still accepts a genuine RS256 token, as expected")
	}
}

// ---------------------------------------------------------------------------
// Step 4: "alg":"none" handling.
// ---------------------------------------------------------------------------

func buildNoneAlgToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	headerJSON := []byte(`{"alg":"none","typ":"JWT"}`)
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON) + "." // empty signature segment
}

func TestJWTNoneAlgorithmRejected(t *testing.T) {
	now := time.Now()
	tokStr := buildNoneAlgToken(t, baseValidClaims(now))
	t.Logf("constructed alg:none token: %q", tokStr)

	// (1) Against the REAL existing harness parser (jwtParser, defined in
	// fuzz_test.go, same package): WithValidMethods lists only the RSA/ECDSA
	// family names, "none" is not among them.
	var got1 jwt.MapClaims
	_, err1 := jwtParser.ParseWithClaims(tokStr, &got1, func(tok *jwt.Token) (interface{}, error) {
		return &researchRSAKey.PublicKey, nil
	})
	t.Logf("layer 1 -- harness parser's WithValidMethods allow-list (no \"none\" listed): err=%v", err1)
	if err1 == nil {
		t.Fatalf("CRITICAL: alg:none token was ACCEPTED by the harness parser")
	}

	// (2) Isolate the library's SECOND, independent defense: even with NO
	// WithValidMethods restriction at all, SigningMethodNone.Verify() only
	// succeeds if the keyfunc explicitly returns the magic
	// unsafeNoneMagicConstant value (jwt.UnsafeAllowNoneSignatureType).
	unrestricted := jwt.NewParser() // deliberately no WithValidMethods
	var got2 jwt.MapClaims
	_, err2 := unrestricted.ParseWithClaims(tokStr, &got2, func(tok *jwt.Token) (interface{}, error) {
		return &researchRSAKey.PublicKey, nil // an ordinary key, NOT the magic constant
	})
	t.Logf("layer 2 -- no WithValidMethods restriction, ordinary keyfunc: err=%v", err2)
	if err2 == nil {
		t.Fatalf("CRITICAL: alg:none token accepted without the magic constant")
	}

	// (3) Show exactly what it takes to accept alg:none: explicit,
	// deliberate opt-in via jwt.UnsafeAllowNoneSignatureType.
	var got3 jwt.MapClaims
	tok3, err3 := unrestricted.ParseWithClaims(tokStr, &got3, func(tok *jwt.Token) (interface{}, error) {
		return jwt.UnsafeAllowNoneSignatureType, nil
	})
	t.Logf("layer 3 -- explicit UnsafeAllowNoneSignatureType opt-in: err=%v valid=%v", err3, tok3.Valid)
	if err3 != nil || !tok3.Valid {
		t.Errorf("expected explicit opt-in to accept the none-alg token, got err=%v", err3)
	}
}

// ---------------------------------------------------------------------------
// Step 5: adversarial reading of validator.go, demonstrated concretely.
// ---------------------------------------------------------------------------

// (a) aud/iss are compared with exact string equality (no case-folding), and
// an array-valued aud passes on ANY single match (default expectAllAud=false).
func TestJWTValidator_AudienceCaseSensitivityAndArraySemantics(t *testing.T) {
	now := time.Now()

	// (a1) case-mismatched issuer must be rejected -- confirms iss == cmp is
	// exact, no normalization.
	c1 := baseValidClaims(now)
	c1["iss"] = "HTTPS://ISSUER.EXAMPLE.COM"
	tok1, _ := signWithAlg("RS256", c1)
	_, err1 := claimsValidatorParser.ParseWithClaims(tok1, &jwt.MapClaims{}, correctKeyfunc)
	t.Logf("(a1) case-mismatched iss vs %q: err=%v", researchIssuer, err1)
	if err1 == nil {
		t.Errorf("(a1) case-mismatched issuer was WRONGLY accepted -- no case-folding expected, none found")
	}

	// (a2) array-valued aud containing the expected audience among others
	// must pass (spec-compliant "any of" semantics under WithAudience).
	c2 := baseValidClaims(now)
	c2["aud"] = []string{"some-other-audience", researchAudience, "yet-another"}
	tok2, _ := signWithAlg("RS256", c2)
	_, err2 := claimsValidatorParser.ParseWithClaims(tok2, &jwt.MapClaims{}, correctKeyfunc)
	t.Logf("(a2) aud array containing expected audience among 2 others: err=%v", err2)
	if err2 != nil {
		t.Errorf("(a2) expected any-of aud match to succeed, got %v", err2)
	}

	// (a3) array-valued aud with NO matching entry must be rejected.
	c3 := baseValidClaims(now)
	c3["aud"] = []string{"only-wrong-audience"}
	tok3, _ := signWithAlg("RS256", c3)
	_, err3 := claimsValidatorParser.ParseWithClaims(tok3, &jwt.MapClaims{}, correctKeyfunc)
	t.Logf("(a3) aud array with no matching entries: err=%v", err3)
	if err3 == nil {
		t.Errorf("(a3) non-matching aud array was WRONGLY accepted")
	}
}

// (b) WithLeeway is added in the permissive direction on BOTH exp and nbf
// independently (each widens its own window, not a shared/compounded one).
func TestJWTValidator_LeewayAppliedBothDirections(t *testing.T) {
	now := time.Now()
	leeway := 30 * time.Second
	leewayParser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithLeeway(leeway),
	)

	// exp 10s in the past: rejected with zero leeway, but verifyExpiresAt
	// checks cmp.Before(exp + leeway), so 30s leeway must let it PASS.
	c1 := baseValidClaims(now)
	c1["exp"] = now.Add(-10 * time.Second).Unix()
	tok1, _ := signWithAlg("RS256", c1)
	_, err1 := leewayParser.ParseWithClaims(tok1, &jwt.MapClaims{}, correctKeyfunc)
	t.Logf("(b1) exp 10s in the past, 30s leeway (expect PASS): err=%v", err1)
	if err1 != nil {
		t.Errorf("(b1) leeway did not extend exp forward as expected: %v", err1)
	}

	// nbf 10s in the future: verifyNotBefore checks !cmp.Before(nbf - leeway),
	// so 30s leeway must let it PASS too.
	c2 := baseValidClaims(now)
	c2["nbf"] = now.Add(10 * time.Second).Unix()
	tok2, _ := signWithAlg("RS256", c2)
	_, err2 := leewayParser.ParseWithClaims(tok2, &jwt.MapClaims{}, correctKeyfunc)
	t.Logf("(b2) nbf 10s in the future, 30s leeway (expect PASS): err=%v", err2)
	if err2 != nil {
		t.Errorf("(b2) leeway did not extend nbf backward as expected: %v", err2)
	}

	// exp 60s in the past should still be REJECTED even with 30s leeway --
	// confirms leeway doesn't silently grow beyond its configured value.
	c3 := baseValidClaims(now)
	c3["exp"] = now.Add(-60 * time.Second).Unix()
	tok3, _ := signWithAlg("RS256", c3)
	_, err3 := leewayParser.ParseWithClaims(tok3, &jwt.MapClaims{}, correctKeyfunc)
	t.Logf("(b3) exp 60s in the past, 30s leeway (expect REJECT): err=%v", err3)
	if err3 == nil {
		t.Errorf("(b3) leeway wrongly extended beyond its configured window")
	}
}

// (c) "kid" header handling: golang-jwt/jwt/v5 source has NO code path that
// reads, validates, or sanitizes token.Header["kid"] anywhere (confirmed by
// grep across every non-test .go file in the module -- the only match is a
// comment in token.go mentioning it as a typical Header use-case). The
// Keyfunc callback receives the whole *jwt.Token (Header included) and it is
// entirely the CALLER's responsibility to treat "kid" as untrusted input --
// e.g. never use it directly as a filesystem path, a URL, or a raw key-store
// lookup key without validation. This is stated here as a design fact
// confirmed by source inspection, not something exploitable inside the
// library itself, since the library does nothing with "kid" at all.

// ---------------------------------------------------------------------------
// Step 2: typed, claim-value-driven fuzz target across all four algorithm
// families. Unlike FuzzJWTParseIDToken (raw string mutation), every input
// this target signs is signed with a REAL, matching-algorithm key, so the
// resulting token always carries a genuinely valid signature -- letting the
// fuzzer explore validator.go's claim-checking logic directly instead of
// dying at signature verification on every single input.
// ---------------------------------------------------------------------------

var fuzzClaimsParser = jwt.NewParser(
	jwt.WithValidMethods([]string{"RS256", "ES256", "EdDSA", "HS256"}),
	jwt.WithAudience(researchAudience),
	jwt.WithIssuer(researchIssuer),
	jwt.WithSubject(researchSubject),
	jwt.WithExpirationRequired(),
	jwt.WithIssuedAt(), // enables verifyIssuedAt, otherwise never invoked by Validate()
	jwt.WithLeeway(5*time.Second),
)

func FuzzJWTClaimsValidation(f *testing.F) {
	type seed struct {
		algIdx     int8
		claimMode  int8
		offsetSecs int64
		strParam   string
	}
	seeds := []seed{
		{0, 0, 0, ""},               // RS256 baseline valid
		{1, 0, 0, ""},               // ES256 baseline valid
		{2, 0, 0, ""},               // EdDSA baseline valid
		{3, 0, 0, ""},               // HS256 baseline valid
		{0, 1, 3600, ""},            // expired exp (RS256)
		{1, 2, 3600, ""},            // future nbf (ES256)
		{2, 3, 7200, ""},            // iat far future (EdDSA)
		{3, 4, 0, "wrong-audience"}, // mismatched aud (HS256)
		{0, 5, 0, "https://wrong-issuer.example.com"}, // mismatched iss (RS256)
		{1, 6, 0, "wrong-subject"},                    // mismatched sub (ES256)
		{2, 7, 0, ""},                                 // aud missing entirely (EdDSA)
		{3, 8, 3, ""},                                 // exp/leeway boundary (HS256)
		{0, 9, 0, "https://api.example.com"},          // aud as single string, not array
	}
	for _, s := range seeds {
		f.Add(s.algIdx, s.claimMode, s.offsetSecs, s.strParam)
	}

	algs := []string{"RS256", "ES256", "EdDSA", "HS256"}

	f.Fuzz(func(t *testing.T, algIdx int8, claimMode int8, offsetSecs int64, strParam string) {
		alg := algs[((int(algIdx)%len(algs))+len(algs))%len(algs)]

		// Bound offsetSecs into a sane range so time.Duration math can't
		// overflow, and so the fuzzer's exploration stays near the
		// exp/nbf/leeway boundaries that actually matter.
		off := offsetSecs % 100000
		if off < 0 {
			off = -off
		}

		if len(strParam) > 256 {
			strParam = strParam[:256]
		}

		now := time.Now()
		claims := baseValidClaims(now)

		switch ((int(claimMode) % 10) + 10) % 10 {
		case 0:
			// leave claims valid -- control case
		case 1:
			claims["exp"] = now.Add(-time.Duration(off)*time.Second - time.Second).Unix()
		case 2:
			claims["nbf"] = now.Add(time.Duration(off)*time.Second + time.Second).Unix()
		case 3:
			claims["iat"] = now.Add(time.Duration(off)*time.Second + time.Second).Unix()
		case 4:
			claims["aud"] = strParam
		case 5:
			claims["iss"] = strParam
		case 6:
			claims["sub"] = strParam
		case 7:
			delete(claims, "aud")
		case 8:
			// Boundary case around the 5s leeway configured on fuzzClaimsParser.
			claims["exp"] = now.Add(time.Duration(off%20)*time.Second - 5*time.Second).Unix()
		case 9:
			claims["aud"] = strParam // single-string aud, exercises the "string" branch of parseClaimsString
		}

		tokStr, err := signWithAlg(alg, claims)
		if err != nil {
			return
		}

		var out jwt.MapClaims
		_, _ = fuzzClaimsParser.ParseWithClaims(tokStr, &out, correctKeyfunc)
		// No pass/fail assertion here beyond "must not panic" -- this
		// target's purpose is coverage of validator.go's claim-checking
		// functions with a genuinely valid signature, which the old
		// raw-byte harness structurally could not produce.
	})
}
