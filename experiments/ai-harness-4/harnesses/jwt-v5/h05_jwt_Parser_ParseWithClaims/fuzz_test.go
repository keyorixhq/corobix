// Harness for jwt.Parser.ParseWithClaims (AI-HARNESS-4: stronger oracle).
//
// AI-HARNESS-3 only looked at tokens that were accepted, so a parser that
// rejected everything passed. This version signs its own tokens (SignedString
// is the constructor, not the function under test) and states from the
// documented behaviour which outcome ParseWithClaims must give for each
// combination of parser option, key callback and claim:
//
//   - the method is not in WithValidMethods: ErrTokenSignatureInvalid, before
//     the key callback is even asked;
//   - no key callback, a key callback that fails, an empty verification key set:
//     ErrTokenUnverifiable;
//   - the wrong key, or a key set without the right key: ErrTokenSignatureInvalid;
//     a key set that has the right key at any position: the token is accepted;
//   - claims are validated with the parser's own options (fixed clock here):
//     expired is ErrTokenExpired (and ErrTokenInvalidClaims), a missing exp with
//     WithExpirationRequired is ErrTokenRequiredClaimMissing, and
//     WithoutClaimsValidation turns the claim checks off;
//   - on success the token is Valid and the claims object is filled; on every
//     failure the token is not Valid.
//
// The raw-token path of AI-HARNESS-3 stays: arbitrary bytes, a claims type chosen
// by the first byte, and the same accept-side invariants.
package h05

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type custom struct {
	jwt.RegisteredClaims
	Scope string `json:"scope"`
}

type keys struct{ sign, pub any }

var (
	once    sync.Once
	method  []jwt.SigningMethod
	good    []keys // the keys tokens are signed with
	other   []keys // keys of the same type that did not sign
	hmacKey = []byte("fuzz-hmac-key-0123456789abcdef")
)

const clock = 1_700_000_000

func fixed() time.Time { return time.Unix(clock, 0) }

func rsaKeys() (keys, keys) {
	a, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		panic(err)
	}
	b, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		panic(err)
	}
	return keys{a, &a.PublicKey}, keys{b, &b.PublicKey}
}

func ecKeys() (keys, keys) {
	a, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	b, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return keys{a, &a.PublicKey}, keys{b, &b.PublicKey}
}

func edKeys() (keys, keys) {
	ap, as, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	bp, bs, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return keys{as, ap}, keys{bs, bp}
}

func setup() {
	once.Do(func() {
		method = []jwt.SigningMethod{jwt.SigningMethodHS256, jwt.SigningMethodRS256, jwt.SigningMethodES256, jwt.SigningMethodEdDSA, jwt.SigningMethodPS256}
		ra, rb := rsaKeys()
		pa, pb := rsaKeys()
		ea, eb := ecKeys()
		da, db := edKeys()
		good = []keys{{hmacKey, hmacKey}, ra, ea, da, pa}
		other = []keys{{[]byte("another-hmac-key-0123456789abcd"), []byte("another-hmac-key-0123456789abcd")}, rb, eb, db, pb}
	})
}

// keyFor returns the verification key of the method of the raw-token path.
func verifyKey(t *jwt.Token) (any, error) {
	for i, m := range method {
		if m.Alg() == t.Method.Alg() {
			return good[i].pub, nil
		}
	}
	return nil, errors.New("no key for this method")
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

// parseFn is jwt.NewParser(opts...).ParseWithClaims; the positive control
// passes planted-bug variants through the same oracle.
type parseFn func(opts []jwt.ParserOption, token string, claims jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error)

func realParse(opts []jwt.ParserOption, token string, claims jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
	return jwt.NewParser(opts...).ParseWithClaims(token, claims, kf)
}

// scenario bits
//
//	0-2  key callback: 0 right key, 1 wrong key, 2 nil, 3 fails, 4 empty set,
//	     5 set [wrong, right], 6 set [right, wrong], 7 set [wrong, wrong]
//	3-4  valid methods: 0 not set, 1 lists the method, 2 lists only another one
//	5-6  claims: 0 default, 1 WithoutClaimsValidation, 2 WithExpirationRequired, 3 default
//	7    claims object: 0 MapClaims, 1 *RegisteredClaims
//	8-10 signing method index (mod 5)
//	11   the token has no exp
func expect(s uint16, delta int32) (want error, claimsStage bool) {
	kf, vm, co, noExp := s&7, (s>>3)&3%3, (s>>5)&3, (s>>11)&1 == 1
	switch {
	case vm == 2:
		return jwt.ErrTokenSignatureInvalid, false
	case kf == 2 || kf == 3 || kf == 4:
		return jwt.ErrTokenUnverifiable, false
	case kf == 1 || kf == 7:
		return jwt.ErrTokenSignatureInvalid, false
	case co == 1:
		return nil, true
	case noExp:
		if co == 2 {
			return jwt.ErrTokenRequiredClaimMissing, true
		}
		return nil, true
	case delta <= -2:
		return jwt.ErrTokenExpired, true
	}
	return nil, true
}

func checkModel(parse parseFn, s uint16, delta int32) error {
	if delta >= -1 && delta <= 1 {
		return nil // the clock edge is the validator's business (h17)
	}
	mi := int((s>>8)&7) % len(method)
	m := method[mi]
	noExp := (s>>11)&1 == 1

	var tok *jwt.Token
	if s>>7&1 == 0 {
		mc := jwt.MapClaims{"sub": "who"}
		if !noExp {
			mc["exp"] = clock + int64(delta)
		}
		tok = jwt.NewWithClaims(m, mc)
	} else {
		rc := jwt.RegisteredClaims{Subject: "who"}
		if !noExp {
			rc.ExpiresAt = jwt.NewNumericDate(time.Unix(clock+int64(delta), 0))
		}
		tok = jwt.NewWithClaims(m, rc)
	}
	raw, err := tok.SignedString(good[mi].sign)
	if err != nil {
		return fmt.Errorf("could not sign: %v", err)
	}

	opts := []jwt.ParserOption{jwt.WithTimeFunc(fixed)}
	switch (s >> 3) & 3 % 3 {
	case 1:
		opts = append(opts, jwt.WithValidMethods([]string{"none-such", m.Alg()}))
	case 2:
		opts = append(opts, jwt.WithValidMethods([]string{"none-such"}))
	}
	switch (s >> 5) & 3 {
	case 1:
		opts = append(opts, jwt.WithoutClaimsValidation())
	case 2:
		opts = append(opts, jwt.WithExpirationRequired())
	}

	right, wrong := good[mi].pub, other[mi].pub
	var kf jwt.Keyfunc
	switch s & 7 {
	case 0:
		kf = func(*jwt.Token) (any, error) { return right, nil }
	case 1:
		kf = func(*jwt.Token) (any, error) { return wrong, nil }
	case 3:
		kf = func(*jwt.Token) (any, error) { return nil, errors.New("no key") }
	case 4:
		kf = func(*jwt.Token) (any, error) { return jwt.VerificationKeySet{}, nil }
	case 5:
		kf = func(*jwt.Token) (any, error) {
			return jwt.VerificationKeySet{Keys: []jwt.VerificationKey{wrong, right}}, nil
		}
	case 6:
		kf = func(*jwt.Token) (any, error) {
			return jwt.VerificationKeySet{Keys: []jwt.VerificationKey{right, wrong}}, nil
		}
	case 7:
		kf = func(*jwt.Token) (any, error) {
			return jwt.VerificationKeySet{Keys: []jwt.VerificationKey{wrong, wrong}}, nil
		}
	}

	var claims jwt.Claims = jwt.MapClaims{}
	if s>>7&1 == 1 {
		claims = &jwt.RegisteredClaims{}
	}
	got, gerr := parse(opts, raw, claims, kf)
	want, claimsStage := expect(s, delta)

	if want == nil {
		if gerr != nil {
			return fmt.Errorf("valid token rejected (scenario %#x, delta %d): %v", s, delta, gerr)
		}
		if got == nil || !got.Valid {
			return fmt.Errorf("nil error but token not valid (scenario %#x)", s)
		}
		sub := ""
		switch c := claims.(type) {
		case jwt.MapClaims:
			sub, _ = c["sub"].(string)
		case *jwt.RegisteredClaims:
			sub = c.Subject
		}
		if sub != "who" {
			return fmt.Errorf("claims not filled (scenario %#x): subject %q", s, sub)
		}
		return nil
	}
	if gerr == nil {
		return fmt.Errorf("token accepted but want %v (scenario %#x, delta %d)", want, s, delta)
	}
	if !errors.Is(gerr, want) {
		return fmt.Errorf("want %v, got %v (scenario %#x, delta %d)", want, gerr, s, delta)
	}
	if claimsStage && !errors.Is(gerr, jwt.ErrTokenInvalidClaims) {
		return fmt.Errorf("claims failure without ErrTokenInvalidClaims: %v", gerr)
	}
	if got != nil && got.Valid {
		return fmt.Errorf("error %v but token.Valid", gerr)
	}
	return nil
}

func FuzzJWTParserParseWithClaims(f *testing.F) {
	setup()
	// one seed per key-callback outcome, per valid-methods case, per claims option
	for s := uint16(0); s < 8; s++ {
		f.Add([]byte{}, s|uint16(s)<<8, int32(100))
	}
	f.Add([]byte{}, uint16(0), int32(-100))           // expired
	f.Add([]byte{}, uint16(0|1<<3), int32(100))       // method listed
	f.Add([]byte{}, uint16(0|2<<3), int32(100))       // method not listed
	f.Add([]byte{}, uint16(2|2<<3), int32(100))       // not listed and no key callback
	f.Add([]byte{}, uint16(0|1<<5), int32(-100))      // claims validation off
	f.Add([]byte{}, uint16(0|2<<5|1<<11), int32(100)) // exp required, none present
	f.Add([]byte{}, uint16(0|1<<7), int32(-100))      // RegisteredClaims, expired
	f.Add([]byte{}, uint16(5|1<<7), int32(100))       // key set, right key last
	f.Add([]byte{}, uint16(6|1<<7), int32(100))       // key set, right key first
	f.Add([]byte{}, uint16(0|3<<8|1<<11), int32(100)) // EdDSA, no exp
	f.Add([]byte{}, uint16(0|4<<8|2<<5), int32(100))  // PS256, exp required
	f.Add([]byte{3, 'a', '.', 'b', '.', 'c'}, uint16(0), int32(100))
	for sel := byte(0); sel < 3; sel++ {
		for i, m := range method {
			c := jwt.MapClaims{"sub": "a", "scope": "r", "aud": []string{"x", "y"}, "exp": time.Now().Add(1000 * time.Hour).Unix()}
			if s, err := jwt.NewWithClaims(m, c).SignedString(good[i].sign); err == nil {
				f.Add(append([]byte{sel}, s...), uint16(0), int32(100))
			}
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, scenario uint16, delta int32) {
		if err := checkModel(realParse, scenario, delta); err != nil {
			t.Fatal(err)
		}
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
			return
		}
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
	})
}

// The oracle must pass the real ParseWithClaims and must fire on each planted bug.
func TestPositiveControl_JWTParserParseWithClaims(t *testing.T) {
	setup()
	var scenarios []uint16
	for s := uint16(0); s < 1<<12; s++ {
		if (s>>3)&3 == 3 {
			continue
		}
		scenarios = append(scenarios, s)
	}
	run := func(parse parseFn) error {
		for _, s := range scenarios {
			for _, d := range []int32{-100, 100} {
				if err := checkModel(parse, s, d); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := run(realParse); err != nil {
		t.Fatalf("oracle rejects the real ParseWithClaims: %v", err)
	}
	bugs := map[string]parseFn{
		"rejects everything": func([]jwt.ParserOption, string, jwt.Claims, jwt.Keyfunc) (*jwt.Token, error) {
			return nil, errors.New("no")
		},
		"accepts everything": func(_ []jwt.ParserOption, _ string, c jwt.Claims, _ jwt.Keyfunc) (*jwt.Token, error) {
			return &jwt.Token{Valid: true, Claims: c}, nil
		},
		"ignores the parser options": func(_ []jwt.ParserOption, token string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			return jwt.NewParser().ParseWithClaims(token, c, kf)
		},
		"ignores the valid methods": func(o []jwt.ParserOption, token string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			return jwt.NewParser(o[:1]...).ParseWithClaims(token, c, kf)
		},
		"loses the error class": func(o []jwt.ParserOption, token string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(o, token, c, kf)
			if err != nil {
				return tok, errors.New("failed")
			}
			return tok, nil
		},
		"only tries the first key of a set": func(o []jwt.ParserOption, token string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			first := func(tk *jwt.Token) (any, error) {
				k, err := kf(tk)
				if set, ok := k.(jwt.VerificationKeySet); ok && len(set.Keys) > 1 {
					k = jwt.VerificationKeySet{Keys: set.Keys[:1]}
				}
				return k, err
			}
			if kf == nil {
				first = nil
			}
			return realParse(o, token, c, first)
		},
		"skips the claims check": func(o []jwt.ParserOption, token string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			return realParse(append(o, jwt.WithoutClaimsValidation()), token, c, kf)
		},
		"marks a rejected token valid": func(o []jwt.ParserOption, token string, c jwt.Claims, kf jwt.Keyfunc) (*jwt.Token, error) {
			tok, err := realParse(o, token, c, kf)
			if tok != nil && err != nil {
				tok.Valid = true
			}
			return tok, err
		},
	}
	for name, bug := range bugs {
		if err := run(bug); err == nil {
			t.Errorf("oracle did not notice the planted bug: %s", name)
		}
	}
}
