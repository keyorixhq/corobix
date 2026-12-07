package crossimpl

import (
	"bytes"
	"encoding/asn1"
	"github.com/digitorus/pkcs7"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Understood differences (waivers). Each waiver is narrow (the difference must
// explain the WHOLE disagreement, checked by repairing the Go side and
// re-comparing) and has a canary that fails when the difference disappears, so
// the waiver then gets removed. WAVE1_NO_WAIVERS=1 turns all of them off.

// X1 attribute-value normalisation. XML 1.0 §3.3.3 turns each literal TAB, LF
// and CR (CRLF counts once) inside an attribute value into a space before any
// canonicalisation. Go's encoding/xml (under beevik/etree) keeps them, so the
// canonical form has &#x9; / &#xA; / &#xD; where libxml2's has a space.
// Parser-level difference, found through the C14N oracle.
var attrValRe = regexp.MustCompile(`(="[^"]*")`)

func normalizeAttrWS(doc string) string {
	return attrValRe.ReplaceAllStringFunc(doc, func(m string) string {
		m = strings.ReplaceAll(m, "\r\n", " ")
		return strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(m)
	})
}

// X2 redundant xmlns="" (exclusive C14N only). Exclusive C14N 1.0 renders a
// namespace declaration only where the element visibly uses it; an empty
// default-namespace declaration is rendered only to undeclare a non-empty
// default that an output ancestor declared. goxmldsig's exclusive canonicaliser
// renders ` xmlns=""` also where no output ancestor has a default namespace
// (the document element, or below elements that only declared prefixes). The
// inclusive canonicaliser is correct here.
func repairExclEmptyNS(out []byte) []byte {
	var res []byte
	stack := []bool{false} // does the output ancestor chain have a non-empty default ns?
	i := 0
	for i < len(out) {
		if out[i] != '<' {
			res = append(res, out[i])
			i++
			continue
		}
		rest := out[i:]
		switch {
		case bytes.HasPrefix(rest, []byte("<!--")):
			j := bytes.Index(rest, []byte("-->")) + 3
			res, i = append(res, rest[:j]...), i+j
		case bytes.HasPrefix(rest, []byte("<?")):
			j := bytes.Index(rest, []byte("?>")) + 2
			res, i = append(res, rest[:j]...), i+j
		case bytes.HasPrefix(rest, []byte("</")):
			j := bytes.IndexByte(rest, '>') + 1
			res, i = append(res, rest[:j]...), i+j
			stack = stack[:len(stack)-1]
		default:
			j, q := 1, byte(0)
			for ; j < len(rest); j++ {
				if q != 0 {
					if rest[j] == q {
						q = 0
					}
				} else if rest[j] == '"' {
					q = '"'
				} else if rest[j] == '>' {
					break
				}
			}
			tag := rest[:j+1]
			cur := stack[len(stack)-1]
			if bytes.Contains(tag, []byte(` xmlns=""`)) && !cur {
				tag = bytes.Replace(tag, []byte(` xmlns=""`), nil, 1)
			} else if bytes.Contains(tag, []byte(` xmlns=""`)) {
				cur = false
			} else if bytes.Contains(tag, []byte(` xmlns="`)) {
				cur = true
			}
			res, i = append(res, tag...), i+j+1
			stack = append(stack, cur)
		}
	}
	return res
}

// X3 attribute order. Canonical XML 1.0 §2.2 orders attributes by namespace URI
// (unqualified first), then local name. goxmldsig's etreeutils.SortedAttrs.Less
// compares the local names first and uses the URI only when the local names are
// equal (its own comment says the implementation is "not complete"), so
// `p:x` (urn:p) comes before `q:y` (urn:1). Not a strict weak order either.
// The waiver applies only when the two outputs are equal once the attributes of
// every start tag are put in the same order.
func sortAttrsInTags(out []byte) []byte {
	var res []byte
	i := 0
	for i < len(out) {
		if out[i] != '<' || i+1 >= len(out) || out[i+1] == '/' || out[i+1] == '!' || out[i+1] == '?' {
			// copy text up to the next '<', or a whole comment/PI/end tag
			j := bytes.IndexByte(out[i+1:], '>')
			if out[i] != '<' {
				res = append(res, out[i])
				i++
				continue
			}
			if bytes.HasPrefix(out[i:], []byte("<!--")) {
				j = bytes.Index(out[i:], []byte("-->")) + 2
			} else if bytes.HasPrefix(out[i:], []byte("<?")) {
				j = bytes.Index(out[i:], []byte("?>")) + 1
			} else {
				j++
			}
			res = append(res, out[i:i+j+1]...)
			i += j + 1
			continue
		}
		j, q := 1, byte(0)
		for ; i+j < len(out); j++ {
			c := out[i+j]
			if q != 0 {
				if c == q {
					q = 0
				}
			} else if c == '"' {
				q = '"'
			} else if c == '>' {
				break
			}
		}
		tag := out[i : i+j+1]
		sp := bytes.IndexByte(tag, ' ')
		if sp < 0 {
			res = append(res, tag...)
		} else {
			name, body := tag[:sp], tag[sp+1:len(tag)-1]
			var attrs []string
			for len(body) > 0 {
				e := bytes.Index(body, []byte(`="`))
				if e < 0 {
					break
				}
				end := e + 2 + bytes.IndexByte(body[e+2:], '"') + 1
				attrs = append(attrs, string(body[:end]))
				body = bytes.TrimPrefix(body[end:], []byte(" "))
			}
			sort.Strings(attrs)
			res = append(res, name...)
			for _, a := range attrs {
				res = append(res, ' ')
				res = append(res, a...)
			}
			res = append(res, '>')
		}
		i += j + 1
	}
	return res
}

// c14nWaivedRes returns the name of the waiver(s) that fully explain the
// disagreement, "" if none.
func c14nWaivedRes(class, doc string, excl bool, g, x c14nRes) string {
	if waiversOff() || class != "bytes-diff" {
		return ""
	}
	type cand struct {
		label string
		out   []byte
	}
	cands := []cand{{"", g.out}}
	if n := goC14N(normalizeAttrWS(doc), excl); n.ok {
		cands = append(cands, cand{"X1", n.out})
		if excl {
			cands = append(cands, cand{"X1+X2", repairExclEmptyNS(n.out)})
		}
	}
	if excl {
		cands = append(cands, cand{"X2", repairExclEmptyNS(g.out)})
	}
	want := sortAttrsInTags(x.out)
	best := ""
	for _, c := range cands {
		label := ""
		switch {
		case bytes.Equal(c.out, x.out):
			label = c.label
		case bytes.Equal(sortAttrsInTags(c.out), want):
			label = strings.TrimPrefix(c.label+"+X3", "+")
		default:
			continue
		}
		if label == "" {
			return ""
		}
		if best == "" || len(label) < len(best) {
			best = label
		}
	}
	return best
}

func TestKnownX3Canary(t *testing.T) {
	doc := `<a xmlns:p="urn:p" xmlns:q="urn:1" q:y="v" p:x="v"/>`
	for _, excl := range []bool{false, true} {
		x, err := xmllintC14N(doc, excl)
		if !oracleOrSkip(t, err) {
			return
		}
		g := goC14N(doc, excl)
		if bytes.Equal(g.out, x.out) {
			t.Fatalf("X3 gone for excl=%v: remove waiver X3", excl)
		}
		if w := c14nWaivedRes("bytes-diff", doc, excl, g, x); !strings.Contains(w, "X3") {
			t.Fatalf("X3 does not explain its canary (excl=%v): %q", excl, w)
		}
	}
}

func c14nWaived(class, doc string, excl bool) bool {
	g := goC14N(doc, excl)
	x, err := xmllintC14N(doc, excl)
	if err != nil {
		return false
	}
	return c14nWaivedRes(class, doc, excl, g, x) != ""
}

func TestKnownX1Canary(t *testing.T) {
	doc := "<a b=\"x\ty\"/>"
	x, err := xmllintC14N(doc, false)
	if !oracleOrSkip(t, err) {
		return
	}
	g := goC14N(doc, false)
	if bytes.Equal(g.out, x.out) {
		t.Fatalf("X1 gone (go and libxml2 agree on literal TAB in attribute): remove waiver X1")
	}
	if !bytes.Equal(goC14N(normalizeAttrWS(doc), false).out, x.out) {
		t.Fatal("X1 does not explain the difference")
	}
}

func TestKnownX2Canary(t *testing.T) {
	doc := `<a xmlns=""/>`
	x, err := xmllintC14N(doc, true)
	if !oracleOrSkip(t, err) {
		return
	}
	if g := goC14N(doc, true); bytes.Equal(g.out, x.out) {
		t.Fatal("X2 gone for exclusive C14N: remove waiver X2")
	} else if !bytes.Equal(repairExclEmptyNS(g.out), x.out) {
		t.Fatal("X2 does not explain the difference")
	}
	// inclusive is correct today; if it ever changes, X2 must not silently cover it
	xi, _ := xmllintC14N(doc, false)
	if gi := goC14N(doc, false); !bytes.Equal(gi.out, xi.out) {
		t.Fatal("inclusive C14N now disagrees too: widen the analysis before waiving")
	}
}

// The waivers must not hide an unrelated difference in the same document.
func TestKnownWaiversNarrow(t *testing.T) {
	doc := "<a xmlns=\"\" b=\"x\ty\">z</a>"
	g := goC14N(doc, true)
	x, err := xmllintC14N(doc, true)
	if !oracleOrSkip(t, err) {
		return
	}
	if w := c14nWaivedRes("bytes-diff", doc, true, g, x); w != "X1+X2" {
		t.Fatalf("expected X1+X2 to explain the combined difference, got %q", w)
	}
	x.out = append(append([]byte{}, x.out...), 'Q') // planted extra difference
	if w := c14nWaivedRes("bytes-diff", doc, true, g, x); w != "" {
		t.Fatalf("waiver %s hid a planted extra difference", w)
	}
}

// ---- CMS waivers -------------------------------------------------------------
//
// C1 (OpenSSL accepts, Go rejects): Go parses every embedded certificate with
// crypto/x509 and fails the whole message on a malformed one (invalid
// PrintableString, bad UTCTime, inner/outer algorithm mismatch ...). The
// signature check does not depend on those fields, and `openssl cms -noverify`
// does not look at them. Stricter-parser difference, not a signature problem.
//
// C2 (OpenSSL accepts, Go rejects): the SignerInfo signatureAlgorithm OID was
// altered to one Go has no mapping for ("pkcs7: unsupported algorithm"). OpenSSL
// takes the algorithm from the signer's key and the digest, so the OID value is
// not used to pick the verification.
//
// C3 (Go accepts, OpenSSL rejects): the SignedData.digestAlgorithms SET (outer)
// holds an unknown digest OID. Go never reads that set (it uses
// SignerInfo.digestAlgorithm); OpenSSL initialises its digest BIO chain from it
// and fails. RFC 5652 §5.1 allows the set to be any collection, so this is
// leniency/strictness, not a verification flaw. The waiver proves it by
// overwriting the outer set with the SignerInfo's own digest algorithm (same
// length) and requiring OpenSSL to then accept with the same content.

// C4 (OpenSSL accepts, Go rejects with "No certificate for signer"): the
// SignerInfo's issuerAndSerialNumber differs from the certificate's issuer only
// in a way X.509 name matching ignores (letter case of a PrintableString,
// whitespace). OpenSSL compares canonical names; Go compares the raw encoding.
//
// C5 (Go accepts, OpenSSL rejects): the encapsulated content inside
// eContent [0] is not tagged OCTET STRING (RFC 5652 §5.2: eContent is an OCTET
// STRING). Go reads the value bytes of whatever element is there. The digest
// covers the same bytes, so no signature is bypassed. The waiver restores the
// OCTET STRING tag and requires OpenSSL to then accept with the same content.

func goCMSErr(der []byte) error {
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return err
	}
	return p7.Verify()
}

// repairOuterDigestSet replaces the contents of SignedData.digestAlgorithms with
// the first signer's digestAlgorithm encoding when the lengths match.
func repairOuterDigestSet(der []byte) ([]byte, bool) {
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if rest, err := asn1.Unmarshal(der, &ci); err != nil || len(rest) != 0 {
		return nil, false
	}
	var sd asn1.RawValue
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, false
	}
	var ver, digSet, encap, tail asn1.RawValue
	rest, err := asn1.Unmarshal(sd.Bytes, &ver)
	if err != nil {
		return nil, false
	}
	if rest, err = asn1.Unmarshal(rest, &digSet); err != nil {
		return nil, false
	}
	if rest, err = asn1.Unmarshal(rest, &encap); err != nil {
		return nil, false
	}
	tail.Bytes = rest
	// last element = signerInfos SET; its first element = SignerInfo SEQ
	var last asn1.RawValue
	r := rest
	for len(r) > 0 {
		if r, err = asn1.Unmarshal(r, &last); err != nil {
			return nil, false
		}
	}
	var si, v, isn, da asn1.RawValue
	if _, err := asn1.Unmarshal(last.Bytes, &si); err != nil {
		return nil, false
	}
	r2, err := asn1.Unmarshal(si.Bytes, &v)
	if err != nil {
		return nil, false
	}
	if r2, err = asn1.Unmarshal(r2, &isn); err != nil {
		return nil, false
	}
	if _, err = asn1.Unmarshal(r2, &da); err != nil {
		return nil, false
	}
	if len(da.FullBytes) != len(digSet.Bytes) {
		return nil, false
	}
	out := append([]byte{}, der...)
	idx := bytes.Index(out, digSet.FullBytes)
	if idx < 0 {
		return nil, false
	}
	copy(out[idx+len(digSet.FullBytes)-len(digSet.Bytes):], da.FullBytes)
	return out, true
}

// repairEContentTag sets the tag of the element inside eContent [0] back to OCTET STRING.
func repairEContentTag(der []byte) ([]byte, bool) {
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, false
	}
	var sd, ver, digSet, encap, oid, wrap asn1.RawValue
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, false
	}
	rest, err := asn1.Unmarshal(sd.Bytes, &ver)
	if err == nil {
		rest, err = asn1.Unmarshal(rest, &digSet)
	}
	if err == nil {
		_, err = asn1.Unmarshal(rest, &encap)
	}
	if err != nil {
		return nil, false
	}
	r, err := asn1.Unmarshal(encap.Bytes, &oid)
	if err != nil {
		return nil, false
	}
	if _, err = asn1.Unmarshal(r, &wrap); err != nil || len(wrap.Bytes) == 0 {
		return nil, false
	}
	idx := bytes.Index(der, wrap.FullBytes)
	if idx < 0 {
		return nil, false
	}
	pos := idx + len(wrap.FullBytes) - len(wrap.Bytes)
	out := append([]byte{}, der...)
	if out[pos] == 0x04 {
		return nil, false
	}
	out[pos] = 0x04
	return out, true
}

func cmsWaivedBy(class string, der []byte) string {
	if waiversOff() {
		return ""
	}
	switch class {
	case "accept:openssl-only":
		if err := goCMSErr(der); err != nil {
			if strings.Contains(err.Error(), "x509:") {
				return "C1"
			}
			if strings.Contains(err.Error(), "unsupported algorithm") {
				return "C2"
			}
			if strings.Contains(err.Error(), "No certificate for signer") {
				return "C4"
			}
		}
	case "accept:go-only":
		if fixed, ok := repairEContentTag(der); ok {
			g := goCMS(fixed)
			x, err := opensslCMS(fixed)
			if err == nil && g.ok && x.ok && bytes.Equal(g.content, x.content) {
				return "C5"
			}
		}
		if fixed, ok := repairOuterDigestSet(der); ok {
			g := goCMS(fixed)
			x, err := opensslCMS(fixed)
			if err == nil && g.ok && x.ok && bytes.Equal(g.content, x.content) {
				return "C3"
			}
		}
	}
	return ""
}

func cmsWaived(class string, der []byte) bool { return cmsWaivedBy(class, der) != "" }

func TestKnownCMSCanaries(t *testing.T) {
	seeds := cmsSeeds()
	check := func(name, want string, mutate func([]byte) []byte, seed []byte) {
		t.Helper()
		der := mutate(append([]byte{}, seed...))
		x, err := opensslCMS(der)
		if !oracleOrSkip(t, err) {
			return
		}
		cls := cmsClass(goCMS(der), x)
		if cls != want {
			t.Fatalf("%s gone: class %q, want %q: remove the waiver", name, cls, want)
		}
		if w := cmsWaivedBy(cls, der); w != name {
			t.Fatalf("%s: waiver says %q", name, w)
		}
	}
	// C1: a character that is not valid in a PrintableString inside the certificate
	// (the 2nd occurrence is the certificate subject; the issuer must stay equal to the
	// SignerInfo's issuerAndSerialNumber or OpenSSL cannot find the signer either)
	check("C1", "accept:openssl-only", func(b []byte) []byte {
		i := bytes.Index(b, []byte("crossimpl"))
		i += len("crossimpl") + bytes.Index(b[i+len("crossimpl"):], []byte("crossimpl"))
		copy(b[i+5:], "@")
		return b
	}, seeds[0])
	// C2: ecdsa-with-SHA1 (1.2.840.10045.4.1) -> 1.2.840.10045.4.5
	check("C2", "accept:openssl-only", func(b []byte) []byte {
		return bytes.Replace(b, []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01}, []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x05}, 1)
	}, seeds[0])
	// C3: first sha1 OID (the outer digestAlgorithms set) 1.3.14.3.2.26 -> .24
	check("C3", "accept:go-only", func(b []byte) []byte {
		return bytes.Replace(b, []byte{0x2b, 0x0e, 0x03, 0x02, 0x1a}, []byte{0x2b, 0x0e, 0x03, 0x02, 0x18}, 1)
	}, seeds[0])
	// C4: letter case of the issuer in the SignerInfo's issuerAndSerialNumber (3rd occurrence)
	check("C4", "accept:openssl-only", func(b []byte) []byte {
		i := bytes.Index(b, []byte("crossimpl"))
		for n := 0; n < 2; n++ {
			i += len("crossimpl") + bytes.Index(b[i+len("crossimpl"):], []byte("crossimpl"))
		}
		b[i] = 'C'
		return b
	}, seeds[0])
	// C5: eContent element tagged UTF8String instead of OCTET STRING
	check("C5", "accept:go-only", func(b []byte) []byte {
		b[bytes.Index(b, []byte("hello cms"))-2] = 0x0c
		return b
	}, seeds[0])
	// narrow: C3 must not hide a corrupted signature
	bad := bytes.Replace(append([]byte{}, seeds[0]...), []byte{0x2b, 0x0e, 0x03, 0x02, 0x1a}, []byte{0x2b, 0x0e, 0x03, 0x02, 0x18}, 1)
	bad[len(bad)-3] ^= 0xff
	if cmsWaivedBy("accept:go-only", bad) != "" {
		t.Fatal("C3 hid a corrupted signature")
	}
}

// J1 (not a waiver: kept out of the generator, canary only). python jsonschema
// checks multipleOf with float division, so 0.3 is "not a multiple of 0.1"
// (0.3/0.1 = 2.9999999999999996); the spec is about the decimal numbers, and
// the Go library (exact rationals) says valid. Reference bug, so divisors in the
// generator are binary-exact (1, 2, 3, 0.5, 0.25).
func TestKnownJ1Canary(t *testing.T) {
	schema := `{` + jsDialect + `,"multipleOf":0.1}`
	g, _ := goJSON(schema, `0.3`)
	p, err := pyJSON(schema, `0.3`)
	if !oracleOrSkip(t, err) {
		return
	}
	if !(g.valid && !p.valid) {
		t.Fatalf("J1 shape gone (go valid=%v python valid=%v): drop the generator restriction", g.valid, p.valid)
	}
}

// J2 pattern dialect. JSON Schema patterns are ECMA-262 regular expressions, in
// which \w and \d are ASCII-only. Go (RE2) agrees; Python re is Unicode-aware
// by default, so "é" matches ^\w+$ there. Reference bug. The waiver repairs the
// Python side (ASCII classes) and re-asks; it applies only if that makes the two
// sides agree.
var jsReW = strings.NewReplacer(`\\w`, `[A-Za-z0-9_]`, `\\d`, `[0-9]`)

func jsWaived(class, schema, instance string) bool {
	if waiversOff() || !strings.Contains(schema, `"pattern"`) {
		return false
	}
	fixed := jsReW.Replace(schema)
	if fixed == schema {
		return false
	}
	g, err1 := goJSON(schema, instance)
	p, err2 := pyJSON(fixed, instance)
	return err1 == nil && err2 == nil && jsClass(g, p) == ""
}

func TestKnownJ2Canary(t *testing.T) {
	schema, inst := `{`+jsDialect+`,"pattern":"^\\w+$"}`, `"é"`
	g, _ := goJSON(schema, inst)
	p, err := pyJSON(schema, inst)
	if !oracleOrSkip(t, err) {
		return
	}
	if !(!g.valid && p.valid) {
		t.Fatalf("J2 shape gone (go valid=%v python valid=%v): remove waiver J2", g.valid, p.valid)
	}
	if !jsWaived("valid:go-false-python-true", schema, inst) {
		t.Fatal("J2 does not explain its canary")
	}
	// narrow: applies only when the schema has \\w or \\d in a pattern
	if jsWaived("valid:go-false-python-true", `{`+jsDialect+`,"pattern":"^[a-z]+$"}`, `"é"`) {
		t.Fatal("J2 applied to a schema without \\w or \\d")
	}
}
