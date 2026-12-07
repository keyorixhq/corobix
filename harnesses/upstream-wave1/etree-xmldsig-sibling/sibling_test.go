// Package siblingwave1 is the etree / goxmldsig sibling-entry-point harness
// (pair 2 of the sibling differential pilot; scope in the project doc
// claude/2026-11-06-sibling-entry-point-differential-pilot-scope.md).
//
// A library that offers two routes to the same job should give the same
// answer through each. A disagreement marks a missing check on one route.
// The single-API goxmldsig harness fuzzes each route alone; this one only
// compares routes with each other. Pins: keyorix-87586ad0e.tsv
// (goxmldsig v1.6.1, beevik/etree v1.8.1).
//
//	R1 PARSE-SIBLINGS   ReadFromBytes / ReadFromString / ReadFrom over a
//	                    one-byte reader / ReadFrom over 7-byte chunks must
//	                    agree on accept/reject and on the parsed tree.
//	R2 CANON-PURE       Canonicalize must not change its input element.
//	   C14N-SIBLINGS    C14N 1.0 and 1.1 must agree on an element with no
//	                    xml:* attribute anywhere near it.
//	R3 SIGN-DIGEST      DigestValue of the in-memory tree equals that of its
//	                    serialize + reparse (the relying party's view).
//	   VERIFY-SIBLINGS  Validate gives the same verdict on the in-memory
//	                    signed tree and on its serialize + reparse.
//
// Every result is a candidate: read both routes before recording anything.
// Understood differences are waived narrowly in known_test.go with a canary;
// WAVE1_NO_WAIVERS=1 turns the waivers off.
package siblingwave1

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"testing/iotest"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

var (
	signer     *ecdsa.PrivateKey
	signerCert []byte
	certStore  *dsig.MemoryX509CertificateStore
)

func init() {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "wave1-sibling"},
		NotBefore:    time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	signer, signerCert = k, der
	certStore = &dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{c}}
}

const (
	maxDocBytes = 4096
	maxElements = 200
)

var canonNames = [...]string{"C14N 1.1", "exclusive C14N", "C14N 1.0"}

var canonicalizers = []func() dsig.Canonicalizer{
	dsig.MakeC14N11Canonicalizer,
	func() dsig.Canonicalizer { return dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("") },
	dsig.MakeC14N10RecCanonicalizer,
}

type chunkReader struct {
	r io.Reader
	n int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(p) > c.n {
		p = p[:c.n]
	}
	return c.r.Read(p)
}

// ---- R1 --------------------------------------------------------------------

var routeNames = [...]string{"ReadFromBytes", "ReadFromString", "ReadFrom(one-byte reader)", "ReadFrom(7-byte chunks)"}

func parseRoutes(raw []byte) (ok [4]bool, out [4]string) {
	read := [4]func(d *etree.Document) error{
		func(d *etree.Document) error { return d.ReadFromBytes(raw) },
		func(d *etree.Document) error { return d.ReadFromString(string(raw)) },
		func(d *etree.Document) error {
			_, err := d.ReadFrom(iotest.OneByteReader(bytes.NewReader(raw)))
			return err
		},
		func(d *etree.Document) error {
			_, err := d.ReadFrom(&chunkReader{bytes.NewReader(raw), 7})
			return err
		},
	}
	for i, f := range read {
		d := etree.NewDocument()
		if f(d) != nil {
			continue
		}
		s, err := d.WriteToString()
		if err != nil {
			continue
		}
		ok[i], out[i] = true, s
	}
	return
}

func checkParse(raw []byte) string {
	if len(raw) > maxDocBytes {
		return ""
	}
	ok, out := parseRoutes(raw)
	for i := 1; i < 4; i++ {
		if ok[i] != ok[0] {
			return "PARSE-SIBLINGS: accept/reject differs, ReadFromBytes vs " + routeNames[i]
		}
		if ok[i] && out[i] != out[0] {
			if !waiversOff() && parseSiblingsWaived(raw) {
				return ""
			}
			return "PARSE-SIBLINGS: parsed tree differs, ReadFromBytes vs " + routeNames[i]
		}
	}
	return ""
}

// ---- helpers ---------------------------------------------------------------

func serialize(root *etree.Element) []byte {
	doc := etree.NewDocument()
	doc.SetRoot(root.Copy())
	b, err := doc.WriteToBytes()
	if err != nil {
		return nil
	}
	return b
}

func parse(b []byte) *etree.Element {
	doc := etree.NewDocument()
	if doc.ReadFromBytes(b) != nil {
		return nil
	}
	return doc.Root()
}

func validate(root *etree.Element) error {
	_, err := dsig.NewDefaultValidationContext(certStore).Validate(root)
	return err
}

func nsWellFormed(el *etree.Element) bool {
	var walk func(e *etree.Element, scope map[string]bool) bool
	walk = func(e *etree.Element, scope map[string]bool) bool {
		local := map[string]bool{}
		for k := range scope {
			local[k] = true
		}
		for _, a := range e.Attr {
			if a.Space == "xmlns" {
				local[a.Key] = true
			}
		}
		if e.Space != "" && e.Space != "xml" && !local[e.Space] {
			return false
		}
		for _, a := range e.Attr {
			if a.Space != "" && a.Space != "xmlns" && a.Space != "xml" && !local[a.Space] {
				return false
			}
		}
		for _, c := range e.ChildElements() {
			if !walk(c, local) {
				return false
			}
		}
		return true
	}
	return walk(el, map[string]bool{})
}

func hasXMLAttr(el *etree.Element) bool {
	for e := el; e != nil; e = e.Parent() {
		for _, a := range e.Attr {
			if a.Space == "xml" {
				return true
			}
		}
	}
	for _, c := range el.FindElements(".//*") {
		for _, a := range c.Attr {
			if a.Space == "xml" {
				return true
			}
		}
	}
	return false
}
