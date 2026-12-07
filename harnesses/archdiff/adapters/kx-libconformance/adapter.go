package adapter

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strconv"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/digitorus/pkcs7"
)

func init() {
	AdxRegister("etree-roundtrip", func(tb testing.TB) [][]byte {
		var o [][]byte
		for _, s := range []string{`<a><b x="1">t</b><c/></a>`, `<r xmlns:z="urn:z"><z:e a="1" b="2">x</z:e></r>`, `<!-- c --><a>&amp;<![CDATA[<raw>]]></a>`, `<a><![CDATA[]]></a>`} {
			o = append(o, []byte(s))
		}
		return o
	}, func(in []byte, d *AdxD) {
		if len(in) > 16384 {
			d.Str("skip", "size")
			return
		}
		doc := etree.NewDocument()
		err := doc.ReadFromBytes(in)
		d.Err("read", err)
		if err != nil {
			return
		}
		d.Deep()
		s1, err := doc.WriteToBytes()
		d.Err("w1", err)
		d.Bytes("s1", s1)
		doc2 := etree.NewDocument()
		d.Err("r2", doc2.ReadFromBytes(s1))
		s2, err := doc2.WriteToBytes()
		d.Err("w2", err)
		d.Bytes("s2", s2)
		doc.Indent(2)
		s3, err := doc.WriteToBytes()
		d.Err("indent", err)
		d.Bytes("indented", s3)
		if r := doc.Root(); r != nil {
			d.Str("root", r.Space+":"+r.Tag)
			d.Int("children", int64(len(r.ChildElements())))
		}
	})
	AdxRegister("pkcs7-parse", func(tb testing.TB) [][]byte {
		o := [][]byte{{0x30, 0x03, 0x02, 0x01, 0x01}, []byte("0\x81\xc400\x02\x01\xf8"), {}}
		// valid SignedData (random key and signing time: seeds are materialised once)
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return o
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "archdiff"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return o
		}
		cert, _ := x509.ParseCertificate(der)
		for _, content := range []string{"hello", "", "a longer signed content body"} {
			sd, err := pkcs7.NewSignedData([]byte(content))
			if err != nil {
				continue
			}
			if err := sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
				continue
			}
			if b, err := sd.Finish(); err == nil {
				o = append(o, b)
			}
		}
		return o
	}, func(in []byte, d *AdxD) {
		if len(in) > 16384 {
			d.Str("skip", "size")
			return
		}
		p, err := pkcs7.Parse(in)
		d.Err("parse", err)
		if err != nil {
			return
		}
		d.Deep()
		d.Bytes("content", p.Content)
		d.Int("certs", int64(len(p.Certificates)))
		for i, c := range p.Certificates {
			d.Bytes("cert"+strconv.Itoa(i), c.Raw)
		}
		d.Int("signers", int64(len(p.Signers)))
		for i, s := range p.Signers {
			d.Bytes("issuer"+strconv.Itoa(i), s.IssuerAndSerialNumber.IssuerName.FullBytes)
			d.Bytes("serial"+strconv.Itoa(i), s.IssuerAndSerialNumber.SerialNumber.Bytes())
		}
	})
}
