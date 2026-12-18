// Harness for jwt.Parser.ParseUnverified, written from the prepared input file
// only.
//
// Doc comment: it does not verify the signature, so the result must never be
// Valid. Oracle: no panic; on success Valid is false, there are three parts,
// the parts match a split on "."; and whenever the verifying Parse accepts a
// string, ParseUnverified must accept it too and yield the same header alg.
//
// ETHARD2 additions (mutation-health survivors, see ../../../ETHARD2-NOTE.md).
// The oracle above only looked at successes and at a relation to Parse, so a
// parser that wrongly rejects, ignores an option or reports the wrong error was
// invisible. oracle() now also compares the result with a reference decoder
// written in the harness from the documented token format (reference()): split
// on ".", base64url (no line breaks, per RFC 7515), JSON header, JSON claims,
// string alg that names a known method, base64url signature; error kind and
// message follow the order of those steps. The first byte `sel` is unchanged
// for the claims type (sel%3); sel/3 now also picks the parser options:
// bits 0-1 decode mode (0 default, 1 WithPaddingAllowed, 2 WithStrictDecoding,
// 3 both), bit 2 WithJSONNumber. Exact comparison runs for the default decode
// mode without WithJSONNumber on MapClaims (json.Decoder, used with that option,
// ignores trailing data after the claims, json.Unmarshal does not); options are checked through constructed tokens with known
// answers (padded segments, segments whose length is a multiple of 4, the empty
// signature, non-canonical trailing bits, embedded CR/LF, extra dots) and the
// relations strict ⊆ lenient and default ⊆ padding-allowed on the fuzz input.
package h16

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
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

// mode is the parser configuration derived from sel/3.
type mode struct{ pad, strict, num bool }

func modeOf(sel byte) mode {
	o := sel / 3
	return mode{pad: o&1 != 0, strict: o&2 != 0, num: o&4 != 0}
}

func (m mode) parser() *jwt.Parser {
	var o []jwt.ParserOption
	if m.pad {
		o = append(o, jwt.WithPaddingAllowed())
	}
	if m.strict {
		o = append(o, jwt.WithStrictDecoding())
	}
	if m.num {
		o = append(o, jwt.WithJSONNumber())
	}
	return jwt.NewParser(o...)
}

type parseFn func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error)

func realParse(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
	return m.parser().ParseUnverified(raw, c)
}

func FuzzParseUnverified(f *testing.F) {
	s, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "a", "exp": time.Now().Add(1000 * time.Hour).Unix()}).SignedString(key)
	for sel := byte(0); sel < 3; sel++ {
		f.Add(sel, s)
	}
	f.Add(byte(0), "a.b.c")
	f.Add(byte(0), "eyJhbGciOiJub25lIn0.e30.")
	f.Add(byte(0), "..")
	// ETHARD2: every option combination on a valid token, and the shapes of
	// the constructed table as raw seeds (the oracle builds its own as well).
	for sel := byte(3); sel < 3*8; sel++ {
		f.Add(sel, s)
	}
	for _, b := range malformed() {
		f.Add(byte(0), b.raw)
		f.Add(byte(3), b.raw)
	}
	for _, v := range variants() {
		f.Add(byte(0), v.raw)
		f.Add(byte(3), v.raw)
		f.Add(byte(6), v.raw)
	}
	f.Fuzz(func(t *testing.T, sel byte, raw string) {
		tok, parts, err := jwt.NewParser().ParseUnverified(raw, claimsFor(sel))
		if err != nil {
			if tok != nil && tok.Valid {
				t.Fatalf("error %v but Valid", err)
			}
		} else {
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
		}
		if err := oracle(realParse, sel, raw); err != nil {
			t.Fatal(err)
		}
	})
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

type bad struct {
	name string
	raw  string
	kind error
	msg  string
}

func malformed() []bad {
	hdr := b64(`{"alg":"HS256","typ":"JWT"}`)
	return []bad{
		{"no dot", "abc", jwt.ErrTokenMalformed, "invalid number of segments"},
		{"one dot", "a.b", jwt.ErrTokenMalformed, "invalid number of segments"},
		{"three dots", "a.b.c.d", jwt.ErrTokenMalformed, "invalid number of segments"},
		{"empty", "", jwt.ErrTokenMalformed, "invalid number of segments"},
		{"header not base64", "!!!." + b64("{}") + ".sig", jwt.ErrTokenMalformed, "could not base64 decode header"},
		{"header not json", b64("notjson") + "." + b64("{}") + ".sig", jwt.ErrTokenMalformed, "could not JSON decode header"},
		{"claims not base64", hdr + ".!!!.sig", jwt.ErrTokenMalformed, "could not base64 decode claim"},
		{"claims not json", hdr + "." + b64("notjson") + ".sig", jwt.ErrTokenMalformed, "could not JSON decode claim"},
		{"alg missing", b64(`{}`) + "." + b64("{}") + ".sig", jwt.ErrTokenUnverifiable, "signing method (alg) is unspecified"},
		{"alg not a string", b64(`{"alg":5}`) + "." + b64("{}") + ".sig", jwt.ErrTokenUnverifiable, "signing method (alg) is unspecified"},
		{"alg unknown", b64(`{"alg":"FOO"}`) + "." + b64("{}") + ".sig", jwt.ErrTokenUnverifiable, "signing method (alg) is unavailable"},
		{"signature not base64", hdr + "." + b64("{}") + ".!!!", jwt.ErrTokenMalformed, "could not base64 decode signature"},
	}
}

// variant is a token with a known outcome per decode mode.
type variant struct {
	name string
	raw  string
	// ok[i]: accepted in decode mode i (0 default, 1 padding, 2 strict, 3 both)
	ok [4]bool
}

func pad(s string) string {
	if l := len(s) % 4; l > 0 {
		return s + strings.Repeat("=", 4-l)
	}
	return s
}

// noncanon sets non-zero trailing bits in the last character of seg (which
// must have length%4 in {2,3}); the decoded bytes stay the same.
func noncanon(seg string) string {
	const al = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(al, seg[len(seg)-1])
	return seg[:len(seg)-1] + string(al[last|1])
}

func variants() []variant {
	h := b64(`{"alg":"HS256","typ":"JWT"}`)                       // 15 bytes -> 20 chars, multiple of 4
	hn := b64(`{"alg":"none"}`)                                   // 14 bytes -> 19 chars, needs padding
	c1 := b64(`{"sub":"abc"}`)                                    // 13 bytes -> 18 chars (len%4==2)
	c2 := b64(`{"sub":"ab"}`)                                     // 12 bytes -> 16 chars (multiple of 4)
	c3 := b64(`{"sub":"a"} `)                                     // 12 bytes
	c4 := b64(`{"sub":"abcd"}`)                                   // 14 bytes -> 19 chars (len%4==3)
	sig := base64.RawURLEncoding.EncodeToString(make([]byte, 32)) // 43 chars (len%4==3)
	sig3 := base64.RawURLEncoding.EncodeToString([]byte("abc"))   // 4 chars
	_ = c3
	all := [4]bool{true, true, true, true}
	return []variant{
		{"plain", h + "." + c1 + "." + sig, all},
		{"claims multiple of 4", h + "." + c2 + "." + sig, all},
		{"signature multiple of 4", h + "." + c1 + "." + sig3, all},
		{"empty signature, alg none", hn + "." + c1 + ".", all},
		{"empty signature, multiple-of-4 header", h + "." + c1 + ".", all},
		{"padded claims", h + "." + pad(c1) + "." + sig, [4]bool{false, true, false, true}},
		{"padded header", pad(hn) + "." + c1 + "." + sig, [4]bool{false, true, false, true}},
		{"padded signature", h + "." + c1 + "." + pad(sig), [4]bool{false, true, false, true}},
		{"all segments padded", pad(hn) + "." + pad(c1) + "." + pad(sig), [4]bool{false, true, false, true}},
		{"non-canonical claims (len%4==2)", h + "." + noncanon(c1) + "." + sig, [4]bool{true, true, false, false}},
		{"non-canonical claims (len%4==3)", h + "." + noncanon(c4) + "." + sig, [4]bool{true, true, false, false}},
		{"non-canonical signature", h + "." + c1 + "." + noncanon(sig), [4]bool{true, true, false, false}},
		{"non-canonical header", noncanon(hn) + "." + c1 + "." + sig, [4]bool{true, true, false, false}},
		{"LF in header", h[:5] + "\n" + h[5:] + "." + c1 + "." + sig, [4]bool{}},
		{"CR in claims", h + "." + c1[:4] + "\r" + c1[4:] + "." + sig, [4]bool{}},
		{"CRLF in signature", h + "." + c1 + "." + sig[:6] + "\r\n" + sig[6:], [4]bool{}},
		{"CR before the dot", h + "\r." + c1 + "." + sig, [4]bool{}},
	}
}

// ref is the outcome of the reference decoder.
type ref struct {
	kind   error // nil: accepted
	msg    string
	header map[string]any
	sig    []byte
	claims string // claims JSON text when reached
	atJSON bool   // the reference reached the claims-JSON step
}

// reference decodes raw following the documented format (default decoding).
func reference(raw string) ref {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ref{kind: jwt.ErrTokenMalformed, msg: "invalid number of segments"}
	}
	dec := func(s string) ([]byte, error) {
		if strings.ContainsAny(s, "\r\n") {
			return nil, errors.New("line break")
		}
		return base64.RawURLEncoding.DecodeString(s)
	}
	hb, err := dec(parts[0])
	if err != nil {
		return ref{kind: jwt.ErrTokenMalformed, msg: "could not base64 decode header"}
	}
	var hdr map[string]any
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return ref{kind: jwt.ErrTokenMalformed, msg: "could not JSON decode header"}
	}
	cb, err := dec(parts[1])
	if err != nil {
		return ref{kind: jwt.ErrTokenMalformed, msg: "could not base64 decode claim"}
	}
	r := ref{atJSON: true, claims: string(cb), header: hdr}
	var m map[string]any
	if err := json.Unmarshal(cb, &m); err != nil {
		r.kind, r.msg = jwt.ErrTokenMalformed, "could not JSON decode claim"
		return r
	}
	alg, ok := hdr["alg"].(string)
	if !ok {
		r.kind, r.msg = jwt.ErrTokenUnverifiable, "signing method (alg) is unspecified"
		return r
	}
	if jwt.GetSigningMethod(alg) == nil {
		r.kind, r.msg = jwt.ErrTokenUnverifiable, "signing method (alg) is unavailable"
		return r
	}
	sb, err := dec(parts[2])
	if err != nil {
		r.kind, r.msg = jwt.ErrTokenMalformed, "could not base64 decode signature"
		return r
	}
	r.sig = sb
	return r
}

// oracle returns the first violated expectation.
func oracle(parse parseFn, sel byte, raw string) error {
	m := modeOf(sel)
	claims := claimsFor(sel)
	tok, parts, err := parse(m, raw, claims)
	if err != nil {
		if tok != nil && tok.Valid {
			return fmt.Errorf("error %v but Valid", err)
		}
	} else if tok == nil || tok.Valid || len(parts) != 3 {
		return fmt.Errorf("success must give a not-Valid token and 3 parts, got %+v / %d", tok, len(parts))
	}

	// ---- reference decoder (default decode mode, MapClaims: exact) ----
	if !m.pad && !m.strict && !m.num && sel%3 == 0 {
		if e := compareRef(raw, tok, parts, err); e != nil {
			return e
		}
	}
	// ---- relations between decode modes on the fuzz input ----
	okIn := func(mm mode) bool {
		_, _, e := parse(mm, raw, claimsFor(sel))
		return e == nil
	}
	lenient := okIn(mode{num: m.num})
	if okIn(mode{strict: true, num: m.num}) && !lenient {
		return fmt.Errorf("strict decoding accepted what lenient decoding rejected")
	}
	if lenient && !okIn(mode{pad: true, num: m.num}) {
		return fmt.Errorf("WithPaddingAllowed rejected what the default decoding accepts")
	}
	// WithJSONNumber must not turn an accept into a reject. (The converse is NOT
	// required: with the option the claims are read by a json.Decoder, which
	// ignores data after the first JSON value, so `{"a":1}x` is accepted only
	// with the option; see ETHARD2-NOTE.md, finding F1.)
	if sel%3 == 0 && okIn(mode{}) && !okIn(mode{num: true}) {
		return fmt.Errorf("WithJSONNumber rejected what the default parser accepts")
	}

	// ---- known-answer table (independent of the fuzz bytes) ----
	for _, b := range malformed() {
		for _, mm := range []mode{{}, {pad: true}, {strict: true}, {pad: true, strict: true}, {num: true}} {
			bt, _, berr := parse(mm, b.raw, jwt.MapClaims{})
			if berr == nil || !errors.Is(berr, b.kind) || !strings.Contains(berr.Error(), b.msg) || (bt != nil && bt.Valid) {
				return fmt.Errorf("malformed %q (%+v): want %v / %q, got %v", b.name, mm, b.kind, b.msg, berr)
			}
			if !strings.HasPrefix(berr.Error(), b.kind.Error()+": ") {
				return fmt.Errorf("malformed %q: error text %q does not start with %q", b.name, berr, b.kind)
			}
		}
	}
	for _, v := range variants() {
		for i, mm := range []mode{{}, {pad: true}, {strict: true}, {pad: true, strict: true}} {
			vt, vparts, verr := parse(mm, v.raw, jwt.MapClaims{})
			if (verr == nil) != v.ok[i] {
				return fmt.Errorf("variant %q (pad=%v strict=%v): accepted=%v, want %v (err %v)", v.name, mm.pad, mm.strict, verr == nil, v.ok[i], verr)
			}
			if verr != nil {
				if !errors.Is(verr, jwt.ErrTokenMalformed) || vt == nil || vt.Valid {
					return fmt.Errorf("variant %q (pad=%v strict=%v): want ErrTokenMalformed with a non-Valid token, got %v / %+v", v.name, mm.pad, mm.strict, verr, vt)
				}
				continue
			}
			if vt.Valid || len(vparts) != 3 || vt.Raw != v.raw || vt.Method == nil {
				return fmt.Errorf("variant %q: bad success result %+v", v.name, vt)
			}
		}
	}

	// ---- tokens the harness signs itself: fields and claims carried ----
	for _, alg := range []jwt.SigningMethod{jwt.SigningMethodHS256, jwt.SigningMethodHS512, jwt.SigningMethodNone} {
		var k any = key
		if alg == jwt.SigningMethodNone {
			k = jwt.UnsafeAllowNoneSignatureType
		}
		s, serr := jwt.NewWithClaims(alg, jwt.MapClaims{"n": len(raw), "iss": "i", "aud": []string{"a"}}).SignedString(k)
		if serr != nil {
			return fmt.Errorf("harness could not sign: %v", serr)
		}
		wantParts := strings.Split(s, ".")
		for _, mm := range []mode{{}, {num: true}, {pad: true}, {strict: true}, {pad: true, strict: true, num: true}} {
			c := jwt.MapClaims{}
			gt, gparts, gerr := parse(mm, s, c)
			if gerr != nil || gt == nil || gt.Valid {
				return fmt.Errorf("self-signed %s token: %v / %+v", alg.Alg(), gerr, gt)
			}
			if !reflect.DeepEqual(gparts, wantParts) || gt.Raw != s || gt.Method.Alg() != alg.Alg() || gt.Header["alg"] != alg.Alg() {
				return fmt.Errorf("self-signed %s token: parts/raw/method/header wrong: %q %v %v", alg.Alg(), gparts, gt.Method, gt.Header)
			}
			wantSig, _ := base64.RawURLEncoding.DecodeString(wantParts[2])
			if len(wantSig) != len(gt.Signature) || (len(wantSig) > 0 && string(wantSig) != string(gt.Signature)) {
				return fmt.Errorf("self-signed %s token: signature bytes wrong", alg.Alg())
			}
			if c["iss"] != "i" {
				return fmt.Errorf("claims not decoded into the passed MapClaims: %#v", c)
			}
			if mm.num {
				if num, ok := c["n"].(json.Number); !ok || num.String() != fmt.Sprint(len(raw)) {
					return fmt.Errorf("WithJSONNumber: n = %#v", c["n"])
				}
			} else if c["n"] != float64(len(raw)) {
				return fmt.Errorf("n = %#v, want float64", c["n"])
			}
			if gt.Claims == nil || !reflect.DeepEqual(gt.Claims, jwt.Claims(c)) {
				return fmt.Errorf("token.Claims is not the claims object passed in")
			}
		}
		// other claims types, with and without JSON numbers
		for _, mm := range []mode{{}, {num: true}} {
			rc := &jwt.RegisteredClaims{}
			rt, _, rerr := parse(mm, s, rc)
			if rerr != nil || rt == nil || rc.Issuer != "i" || len(rc.Audience) != 1 || rc.Audience[0] != "a" || rt.Claims != jwt.Claims(rc) {
				return fmt.Errorf("RegisteredClaims (%+v) not filled: %v %+v", mm, rerr, rc)
			}
		}
	}
	return nil
}

// compareRef checks the library result for raw against the reference decoder.
func compareRef(raw string, tok *jwt.Token, parts []string, err error) error {
	r := reference(raw)
	if r.kind != nil {
		if err == nil || !errors.Is(err, r.kind) || !strings.Contains(err.Error(), r.msg) {
			return fmt.Errorf("reference rejects %.40q with %v / %q, library gave %v", raw, r.kind, r.msg, err)
		}
		if !strings.HasPrefix(err.Error(), r.kind.Error()+": ") {
			return fmt.Errorf("error text %q does not start with its kind %q", err, r.kind)
		}
		if r.kind == jwt.ErrTokenMalformed && r.msg == "invalid number of segments" {
			if tok != nil || parts != nil {
				return fmt.Errorf("segment-count failure must return no token and no parts, got %+v / %q", tok, parts)
			}
		} else if tok == nil || tok.Valid {
			return fmt.Errorf("failure after splitting must still return the partial token, got %+v", tok)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("reference accepts %.40q, library rejected: %v", raw, err)
	}
	sp := strings.Split(raw, ".")
	if !reflect.DeepEqual(parts, sp) || tok.Raw != raw {
		return fmt.Errorf("parts/raw differ from the split of the input")
	}
	if !reflect.DeepEqual(tok.Header, r.header) {
		return fmt.Errorf("header %v differs from the reference %v", tok.Header, r.header)
	}
	if string(tok.Signature) != string(r.sig) {
		return fmt.Errorf("signature bytes differ from the reference")
	}
	if tok.Method == nil || tok.Method.Alg() != r.header["alg"] {
		return fmt.Errorf("method %v does not match header alg %v", tok.Method, r.header["alg"])
	}
	return nil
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

// ---- planted bugs ----

type bare struct{ inner error }

func (b bare) Error() string { return strings.SplitN(b.inner.Error(), ": ", 2)[0] }
func (b bare) Unwrap() error { return b.inner }

func plantedBugs() map[string]parseFn {
	return map[string]parseFn{
		"padding-option-ignored": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			m.pad = false
			return realParse(m, raw, c)
		},
		"padding-always-allowed": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			m.pad = true
			return realParse(m, raw, c)
		},
		"strict-option-ignored": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			m.strict = false
			return realParse(m, raw, c)
		},
		"strict-always": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			m.strict = true
			return realParse(m, raw, c)
		},
		"json-number-ignored": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			m.num = false
			return realParse(m, raw, c)
		},
		"json-number-always": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			m.num = true
			return realParse(m, raw, c)
		},
		// line breaks tolerated (std base64 skips them)
		"line-breaks-tolerated": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			return realParse(m, strings.NewReplacer("\r", "", "\n", "").Replace(raw), c)
		},
		// extra segments tolerated: first three are used
		"extra-segments-tolerated": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			if p := strings.Split(raw, "."); len(p) > 3 {
				raw = strings.Join(p[:3], ".")
			}
			return realParse(m, raw, c)
		},
		// too few segments tolerated: missing ones are empty
		"missing-segments-tolerated": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			for strings.Count(raw, ".") < 2 && strings.Count(raw, ".") > 0 {
				raw += "."
			}
			return realParse(m, raw, c)
		},
		"valid-token": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if tok != nil && err == nil {
				tok.Valid = true
			}
			return tok, p, err
		},
		"message-dropped": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err != nil {
				return tok, p, bare{err}
			}
			return tok, p, nil
		},
		"unverifiable-reported-as-malformed": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err != nil && errors.Is(err, jwt.ErrTokenUnverifiable) {
				return tok, p, fmt.Errorf("%w: planted", jwt.ErrTokenMalformed)
			}
			return tok, p, err
		},
		"bad-header-json-tolerated": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err != nil && strings.Contains(err.Error(), "JSON decode header") {
				return tok, p, nil
			}
			return tok, p, err
		},
		"bad-claims-json-tolerated": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err != nil && strings.Contains(err.Error(), "JSON decode claim") {
				return tok, p, nil
			}
			return tok, p, err
		},
		"bad-signature-tolerated": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err != nil && strings.Contains(err.Error(), "decode signature") {
				return tok, p, nil
			}
			return tok, p, err
		},
		"bad-base64-header-tolerated": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err != nil && strings.Contains(err.Error(), "base64 decode header") {
				return tok, p, nil
			}
			return tok, p, err
		},
		"alg-problems-tolerated": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err != nil && strings.Contains(err.Error(), "signing method (alg)") {
				return tok, p, nil
			}
			return tok, p, err
		},
		"parts-reordered": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err == nil {
				p = []string{p[1], p[0], p[2]}
			}
			return tok, p, err
		},
		"signature-dropped": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err == nil {
				tok.Signature = nil
			}
			return tok, p, err
		},
		"token-returned-on-split-failure": func(m mode, raw string, c jwt.Claims) (*jwt.Token, []string, error) {
			tok, p, err := realParse(m, raw, c)
			if err != nil && tok == nil {
				tok = &jwt.Token{Raw: raw}
			}
			return tok, p, err
		},
	}
}

func TestPositiveControl_ParseUnverifiedOracle(t *testing.T) {
	s, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "a", "exp": time.Now().Add(time.Hour).Unix()}).SignedString(key)
	type in struct {
		sel byte
		raw string
	}
	inputs := []in{{0, s}, {1, s}, {2, s}, {0, "a.b.c"}, {0, ".."}, {0, ""}, {0, "eyJhbGciOiJub25lIn0.e30."}}
	for sel := byte(3); sel < 24; sel += 3 {
		inputs = append(inputs, in{sel, s})
	}
	for _, b := range malformed() {
		inputs = append(inputs, in{0, b.raw})
	}
	for _, v := range variants() {
		inputs = append(inputs, in{0, v.raw}, in{3, v.raw}, in{6, v.raw})
	}
	for _, i := range inputs {
		if err := oracle(realParse, i.sel, i.raw); err != nil {
			t.Fatalf("oracle fails on the unchanged library for sel=%d %.30q: %v", i.sel, i.raw, err)
		}
	}
	for name, bug := range plantedBugs() {
		caught := false
		for _, i := range inputs {
			if oracle(bug, i.sel, i.raw) != nil {
				caught = true
				break
			}
		}
		if !caught {
			t.Errorf("planted bug %q not caught by the oracle", name)
		}
	}
}
