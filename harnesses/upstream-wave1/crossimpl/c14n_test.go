package crossimpl

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// Pair a: goxmldsig canonicalisers vs libxml2 (xmllint). Both with comments,
// whole document (the root element is the only top-level node, so document and
// element canonical forms coincide).

type c14nRes struct {
	ok  bool
	out []byte
}

func goC14N(doc string, excl bool) c14nRes {
	d := etree.NewDocument()
	if err := d.ReadFromString(doc); err != nil || d.Root() == nil {
		return c14nRes{}
	}
	var c dsig.Canonicalizer
	if excl {
		c = dsig.MakeC14N10ExclusiveWithCommentsCanonicalizerWithPrefixList("")
	} else {
		c = dsig.MakeC14N10WithCommentsCanonicalizer()
	}
	out, err := c.Canonicalize(d.Root())
	if err != nil {
		return c14nRes{}
	}
	return c14nRes{true, out}
}

func xmllintC14N(doc string, excl bool) (c14nRes, error) {
	flag := "--c14n"
	if excl {
		flag = "--exc-c14n"
	}
	r, err := runTool("CROSSIMPL_XMLLINT", "xmllint", []string{"--nonet", flag, "-"}, []byte(doc))
	if err != nil {
		return c14nRes{}, err
	}
	if r.TimedOut {
		return c14nRes{}, fmt.Errorf("%w: xmllint timeout", ErrNoOracle)
	}
	return c14nRes{r.Code == 0, r.Out}, nil
}

// c14nClass: "" = agree (including both rejecting).
func c14nClass(g, x c14nRes) string {
	switch {
	case !g.ok && !x.ok:
		return ""
	case g.ok && !x.ok:
		return "parse:go-accepts-libxml2-rejects"
	case !g.ok && x.ok:
		return "parse:go-rejects-libxml2-accepts"
	case !bytes.Equal(g.out, x.out):
		return "bytes-diff"
	}
	return ""
}

// ---- document generator ----------------------------------------------------

var (
	c14nURIs  = []string{"urn:1", "urn:2", "urn:p"}
	c14nTexts = []string{"t", " ", "a b", "&amp;", "&lt;&gt;", "]]&gt;", "&#13;", "&#10;", "\r\n", "\n", "\t", "é", "&#x2028;", ""}
	c14nAttrV = []string{"v", "", "a b", "&lt;&amp;&quot;", "&#9;&#10;&#13;", "\t", "\n", "\r\n", "  x  ", "é", "&gt;"}
	c14nPfx   = []string{"", "p", "q", "r"}
)

func genEl(r *rd, sc map[string]bool, depth int, sb *strings.Builder) {
	local := map[string]bool{}
	for k, v := range sc {
		local[k] = v
	}
	nsDecls := map[string]string{}
	for i := r.n(3); i > 0; i-- { // up to 2 declarations
		p := r.pick(c14nPfx...)
		if p == "" && r.yes(1, 4) {
			nsDecls[""] = "" // undeclare default
			delete(local, "")
			continue
		}
		nsDecls[p] = r.pick(c14nURIs...)
		local[p] = true
	}
	name := r.pick("a", "b", "c")
	if p := r.pick(c14nPfx...); p != "" && local[p] {
		name = p + ":" + name
	}
	sb.WriteString("<" + name)
	for _, p := range c14nPfx {
		if u, ok := nsDecls[p]; ok {
			if p == "" {
				fmt.Fprintf(sb, ` xmlns="%s"`, u)
			} else {
				fmt.Fprintf(sb, ` xmlns:%s="%s"`, p, u)
			}
		}
	}
	used := map[string]bool{}
	for i := r.n(4); i > 0; i-- {
		an := r.pick("x", "y", "z", "xml:lang", "xml:space")
		if r.yes(1, 3) && !strings.HasPrefix(an, "xml:") {
			if p := r.pick("p", "q", "r"); local[p] {
				an = p + ":" + an
			}
		}
		if used[an] {
			continue
		}
		used[an] = true
		v := r.pick(c14nAttrV...)
		if an == "xml:space" {
			v = r.pick("preserve", "default")
		}
		fmt.Fprintf(sb, ` %s="%s"`, an, v)
	}
	if depth <= 0 || r.yes(1, 4) {
		if r.yes(1, 2) {
			sb.WriteString("/>")
			return
		}
		sb.WriteString(">" + r.pick(c14nTexts...) + "</" + name + ">")
		return
	}
	sb.WriteString(">")
	for i := 1 + r.n(3); i > 0 && !r.done(); i-- {
		switch r.n(8) {
		case 0:
			sb.WriteString(r.pick(c14nTexts...))
		case 1:
			sb.WriteString("<!--" + r.pick("c", " c ", "-x", "") + "-->")
		case 2:
			sb.WriteString("<?" + r.pick("pi", "php") + r.pick("", " d", "  d  ") + "?>")
		case 3:
			sb.WriteString("<![CDATA[" + r.pick("x<y", "&amp;", "]] >", "") + "]]>")
		default:
			genEl(r, local, depth-1, sb)
		}
	}
	sb.WriteString("</" + name + ">")
}

func genDoc(data []byte) string {
	r := &rd{b: data}
	var sb strings.Builder
	genEl(r, map[string]bool{}, 3, &sb)
	return sb.String()
}

var c14nSeeds = []string{
	`<a xmlns:p="urn:p" xmlns="urn:d" b="1" a="2"><p:x p:y="z">t&#13;u</p:x><e/></a>`,
	`<a><b xml:lang="en"><c xml:space="preserve"> x </c></b></a>`,
	`<a xmlns:p="urn:1"><b xmlns:p="urn:2" p:x="1"/></a>`,
	"<a>\r\n<b a=\"x\ty\nz\"/>\n</a>",
	`<a><!-- c --><?pi d?><![CDATA[x<y]]></a>`,
	`<p:a xmlns:p="urn:p" xmlns:q="urn:q"><q:b/></p:a>`,
}

func c14nBoth(t testing.TB, doc string, excl bool) (string, bool) {
	g := goC14N(doc, excl)
	x, err := xmllintC14N(doc, excl)
	if !oracleOrSkip(t, err) {
		return "", false
	}
	return c14nClass(g, x), true
}

func FuzzCrossC14N(f *testing.F) {
	for _, s := range c14nSeeds {
		f.Add([]byte(s))
	}
	for i := 0; i < 8; i++ {
		f.Add(bytes.Repeat([]byte{byte(i*37 + 1), byte(i*11 + 5), byte(i)}, 20))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		doc := genDoc(data)
		for _, excl := range []bool{false, true} {
			cls, ok := c14nBoth(t, doc, excl)
			if !ok {
				return
			}
			if cls != "" && !c14nWaived(cls, doc, excl) {
				t.Fatalf("C14N oracle %s excl=%v doclen=%d", cls, excl, len(doc))
			}
		}
	})
}

// ---- calibration -----------------------------------------------------------

func TestC14NControlSeedsAgree(t *testing.T) {
	for i, s := range c14nSeeds {
		for _, excl := range []bool{false, true} {
			cls, ok := c14nBoth(t, s, excl)
			if !ok {
				return
			}
			if cls != "" && !c14nWaived(cls, s, excl) {
				t.Errorf("seed %d excl=%v: control disagrees: %s", i, excl, cls)
			}
		}
	}
}

// Planted defects on the Go side: each must be flagged on at least one seed.
func TestC14NPlantedDefectsFlagged(t *testing.T) {
	plants := map[string]func(c14nRes) c14nRes{
		"drop-last-byte": func(g c14nRes) c14nRes { g.out = g.out[:len(g.out)-1]; return g },
		"unsorted-attrs": func(g c14nRes) c14nRes {
			g.out = bytes.Replace(g.out, []byte(`a="2" b="1"`), []byte(`b="1" a="2"`), 1)
			return g
		},
		"cr-not-escaped": func(g c14nRes) c14nRes { g.out = bytes.ReplaceAll(g.out, []byte("&#xD;"), []byte("\r")); return g },
		"accept-garbage": func(g c14nRes) c14nRes { return c14nRes{true, []byte("<a></a>")} },
	}
	for name, plant := range plants {
		flagged := false
		for _, s := range c14nSeeds {
			g := goC14N(s, false)
			x, err := xmllintC14N(s, false)
			if !oracleOrSkip(t, err) {
				return
			}
			if g.ok && len(g.out) > 0 && c14nClass(plant(g), x) != "" {
				flagged = true
			}
		}
		if !flagged {
			t.Errorf("planted defect %q was not flagged on any seed", name)
		}
	}
	// A planted parse-acceptance defect: an ill-formed document the Go side "accepts".
	x, err := xmllintC14N(`<a><b></a>`, false)
	if oracleOrSkip(t, err) && c14nClass(c14nRes{true, []byte("<a></a>")}, x) == "" {
		t.Error("planted accept of ill-formed document not flagged")
	}
}

// detData is a deterministic pseudo-random byte string for corpus tests.
func detData(i, n int) []byte {
	data := make([]byte, n)
	x := uint32(i)*2654435761 + 12345
	for j := range data {
		x = x*1664525 + 1013904223
		data[j] = byte(x >> 24)
	}
	return data
}

// Agreement rate over a deterministic corpus (the number the README rule uses).
func TestAgreementRateC14N(t *testing.T) {
	const n = 400
	hist := map[string]int{}
	for i := 0; i < n; i++ {
		doc := genDoc(detData(i, 40))
		for _, excl := range []bool{false, true} {
			cls, ok := c14nBoth(t, doc, excl)
			if !ok {
				return
			}
			if cls != "" {
				g, x := goC14N(doc, excl), c14nRes{}
				x, _ = xmllintC14N(doc, excl)
				if w := c14nWaivedRes(cls, doc, excl, g, x); w != "" {
					cls = "waived:" + w
				}
			}
			if cls == "" {
				cls = "agree"
			} else if os.Getenv("CROSSIMPL_SHOW") == "1" && hist[cls] < 2 {
				g := goC14N(doc, excl)
				x, _ := xmllintC14N(doc, excl)
				t.Logf("SAMPLE %s excl=%v\n doc=%q\n go =%q\n lib=%q", cls, excl, doc, g.out, x.out)
			}
			hist[cls]++
		}
	}
	t.Logf("c14n agreement over %d docs x 2 modes: %v", n, hist)
}
