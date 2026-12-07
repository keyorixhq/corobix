package adapter

import (
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

func init() {
	AdxRegister("c14n", func(tb testing.TB) [][]byte {
		var o [][]byte
		for _, s := range []string{
			`<a xmlns="urn:x" xmlns:p="urn:p" b="2" a="1"><p:c d="&amp;">t&#xD;x</p:c><!-- c --><e/></a>`,
			`<r xmlns:a="urn:a"><a:x xmlns:a="urn:a" a:k="v"/><y xml:lang="en"/></r>`,
			`<?xml version="1.0"?><d><![CDATA[<>&]]><i  j = 'k' /></d>`,
		} {
			o = append(o, []byte(s))
		}
		return o
	}, func(in []byte, d *AdxD) {
		if len(in) > 8192 {
			d.Str("skip", "size")
			return
		}
		doc := etree.NewDocument()
		err := doc.ReadFromBytes(in)
		d.Err("parse", err)
		if err != nil || doc.Root() == nil {
			return
		}
		d.Deep()
		cs := []dsig.Canonicalizer{dsig.MakeC14N11Canonicalizer(), dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(""),
			dsig.MakeC14N10RecCanonicalizer(), dsig.MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList("p a")}
		for i, c := range cs {
			b, e := c.Canonicalize(doc.Root())
			d.Err("err"+string(rune('0'+i)), e)
			d.Bytes("c14n"+string(rune('0'+i)), b)
		}
	})
}
