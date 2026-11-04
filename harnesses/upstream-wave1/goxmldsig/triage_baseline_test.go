package xmldsigwave1

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// TestTriageBaselineFailures classifies the inputs whose signed baseline does
// not verify after a plain serialize + reparse (reach stage 'b', ~4% of
// parseable raw-XML inputs). Skipped unless WAVE1_TRIAGE_CORPUS points at a
// go-fuzz corpus directory of FuzzXMLDSigSignedContentMutation (e.g. the
// $GOCACHE/fuzz/... cache). Prints counts only, never document bytes.
//
//	A  the signed tree fails Validate even in memory (no serialization):
//	   a sign/verify inconsistency inside goxmldsig
//	B  serialize+reparse changes the content (fingerprint differs): the
//	   etree write/parse round-trip, not goxmldsig's verifier
//	C  content-equal after the round-trip, yet verification fails: the two
//	   representations canonicalize differently
func TestTriageBaselineFailures(t *testing.T) {
	dir := os.Getenv("WAVE1_TRIAGE_CORPUS")
	if dir == "" {
		t.Skip("set WAVE1_TRIAGE_CORPUS")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	cls := map[string]int{}
	feats := map[string]map[string]int{"A": {}, "B": {}, "C": {}}
	byCanon := map[string]map[int]int{"A": {}, "B": {}, "C": {}}
	total, usable := 0, 0
	aDetail := map[string]int{}
	for _, f := range files {
		doc, canon, ok := decodeCorpusFile(f)
		if !ok {
			continue
		}
		total++
		if len(doc) > maxDocBytes {
			continue
		}
		root := parse(doc)
		if root == nil || len(mutableElements(root)) > maxElements || hasSignatureChild(root) {
			continue
		}
		usable++
		root.CreateAttr("ID", "_wave1")
		ctx, _ := dsig.NewSigningContext(signer, [][]byte{signerCert})
		ctx.Canonicalizer = canonicalizers[canon%len(canonicalizers)]()
		preSign := root.Copy()
		signed, err := ctx.SignEnveloped(root)
		if err != nil {
			cls["sign-error"]++
			continue
		}
		reparsed := parse(serialize(signed.Copy(), false))
		if reparsed == nil {
			cls["reparse-fails"]++
			continue
		}
		if _, err := validate(reparsed); err == nil {
			cls["ok"]++
			continue
		}
		var c string
		_, memErr := validate(signed)
		switch {
		case memErr != nil:
			c = "A"
			wf := "ns-well-formed"
			if !nsWellFormed(signed) {
				wf = "UNDECLARED-prefix"
			}
			stage := "signedinfo-stage(" + errClass(memErr) + ")"
			// digest stage: what the signer digested vs what the verifier digests
			canonizer := canonicalizers[canon%len(canonicalizers)]()
			signerBytes, e1 := canonizer.Canonicalize(preSign)
			verifyTree := signed.Copy()
			for _, ch := range verifyTree.ChildElements() {
				if isSignature(ch) {
					verifyTree.RemoveChild(ch)
				}
			}
			verifierBytes, e2 := canonizer.Canonicalize(verifyTree)
			if e1 == nil && e2 == nil && !bytes.Equal(signerBytes, verifierBytes) {
				stage = "digest-stage(" + diffClass(signerBytes, verifierBytes) + ")"
			}
			aDetail[wf+" / "+stage]++
		case fingerprint(signed) != fingerprint(reparsed):
			c = "B"
		default:
			c = "C"
		}
		cls[c]++
		byCanon[c][canon%len(canonicalizers)]++
		for _, ft := range features(doc) {
			feats[c][ft]++
		}
	}
	t.Logf("corpus files=%d usable=%d outcomes=%v", total, usable, cls)
	t.Logf("class A detail: %s", sortedCounts(aDetail))
	for _, c := range []string{"A", "B", "C"} {
		t.Logf("class %s by canonicalizer (0=C14N11 1=excC14N10 2=C14N10): %v", c, byCanon[c])
		t.Logf("class %s input features: %v", c, sortedCounts(feats[c]))
	}
}

// nsWellFormed reports whether every element and attribute prefix in el's
// subtree resolves to a namespace URI (the "xml" prefix is implicitly bound).
func nsWellFormed(el *etree.Element) bool {
	ok := true
	var walk func(*etree.Element)
	walk = func(e *etree.Element) {
		if e.Space != "" && e.Space != "xml" && e.NamespaceURI() == "" {
			ok = false
		}
		for _, a := range e.Attr {
			if a.Space != "" && a.Space != "xmlns" && a.Space != "xml" && a.NamespaceURI() == "" {
				ok = false
			}
		}
		for _, c := range e.ChildElements() {
			walk(c)
		}
	}
	walk(el)
	return ok
}

func errClass(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "verification error"), strings.Contains(s, "x509"):
		return "signedinfo-signature-check"
	case strings.Contains(s, "Signature could not be verified"):
		return "digest-or-sigvalue"
	case strings.Contains(s, "Missing"):
		return "missing-ref-or-sig"
	}
	return "other"
}

// diffClass describes where two canonical forms first differ, by category.
func diffClass(a, b []byte) string {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	lo, hi := i-40, i+40
	if lo < 0 {
		lo = 0
	}
	win := func(x []byte) string {
		h := hi
		if h > len(x) {
			h = len(x)
		}
		if lo > len(x) {
			return ""
		}
		return string(x[lo:h])
	}
	wa, wb := win(a), win(b)
	switch {
	case strings.Contains(wa, "xmlns") || strings.Contains(wb, "xmlns"):
		return "namespace-declaration"
	case strings.Contains(wa, "ID=") || strings.Contains(wb, "ID="):
		return "ID-attribute"
	}
	return "other"
}

func hasSignatureChild(root *etree.Element) bool {
	for _, el := range mutableElements(root) {
		for _, c := range el.ChildElements() {
			if isSignature(c) {
				return true
			}
		}
	}
	return false
}

var (
	reAttrWS    = regexp.MustCompile(`="[^"]*[\t\n\r][^"]*"|='[^']*[\t\n\r][^']*'`)
	reCharRef   = regexp.MustCompile(`&#`)
	reEntityRef = regexp.MustCompile(`&[A-Za-z]`)
	reXmlnsEmpty = regexp.MustCompile(`xmlns(:[A-Za-z0-9_.-]+)?=(""|'')`)
	reXmlnsAny  = regexp.MustCompile(`xmlns(:[A-Za-z0-9_.-]+)?=`)
	reUndeclPfx = regexp.MustCompile(`<[A-Za-z_][A-Za-z0-9_.-]*:`)
)

// features tags coarse properties of an input. They are hints for where to
// look, not conclusions.
func features(doc []byte) []string {
	var out []string
	add := func(cond bool, name string) {
		if cond {
			out = append(out, name)
		}
	}
	add(bytes.IndexByte(doc, '\r') >= 0, "CR")
	add(reAttrWS.Match(doc), "ws-in-attr-value")
	add(bytes.Contains(doc, []byte("<![CDATA[")), "CDATA")
	add(reCharRef.Match(doc), "char-ref")
	add(reEntityRef.Match(doc), "entity-ref")
	add(reXmlnsEmpty.Match(doc), "xmlns-undeclare")
	add(len(reXmlnsAny.FindAll(doc, -1)) >= 2, "multiple-xmlns")
	add(reUndeclPfx.Match(doc) && !reXmlnsAny.Match(doc), "prefix-without-any-xmlns")
	add(bytes.Contains(doc, []byte("<!DOCTYPE")), "DOCTYPE")
	add(bytes.Contains(doc, []byte("<?")), "PI-or-decl")
	add(bytes.Contains(doc, []byte("<!--")), "comment")
	nonASCII := false
	for _, b := range doc {
		if b >= 0x80 {
			nonASCII = true
			break
		}
	}
	add(nonASCII, "non-ASCII")
	if len(out) == 0 {
		out = append(out, "none-of-the-above")
	}
	return out
}

func sortedCounts(m map[string]int) string {
	type kv struct {
		k string
		v int
	}
	var s []kv
	for k, v := range m {
		s = append(s, kv{k, v})
	}
	sort.Slice(s, func(i, j int) bool { return s[i].v > s[j].v })
	var b strings.Builder
	for _, e := range s {
		b.WriteString(e.k + "=" + strconv.Itoa(e.v) + " ")
	}
	return b.String()
}

// decodeCorpusFile reads a "go test fuzz v1" file for the raw target's
// argument list ([]byte doc, uint8 op, uint8 canon, uint16 idx, string).
func decodeCorpusFile(path string) (doc []byte, canon int, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, false
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 6 || lines[0] != "go test fuzz v1" {
		return nil, 0, false
	}
	lit := func(s string) (string, bool) {
		e, err := parser.ParseExpr(s)
		if err != nil {
			return "", false
		}
		call, ok := e.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return "", false
		}
		bl, ok := call.Args[0].(*ast.BasicLit)
		if !ok {
			return "", false
		}
		switch bl.Kind {
		case token.STRING:
			v, err := strconv.Unquote(bl.Value)
			return v, err == nil
		case token.CHAR:
			v, _, _, err := strconv.UnquoteChar(bl.Value[1:len(bl.Value)-1], '\'')
			return strconv.Itoa(int(v)), err == nil
		case token.INT:
			return bl.Value, true
		}
		return "", false
	}
	d, ok1 := lit(lines[1])
	c, ok2 := lit(lines[3])
	n, err := strconv.Atoi(c)
	if !ok1 || !ok2 || err != nil {
		return nil, 0, false
	}
	return []byte(d), n, true
}
