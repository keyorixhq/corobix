package oraclekit

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func jsonDec(b []byte) (any, error) {
	var v any
	err := json.Unmarshal(b, &v)
	return v, err
}

func TestMetamorphicJSONGreen(t *testing.T) {
	inputs := []string{
		`{"a":1,"b":[true,null,"xéy"],"c":{"d":"e","f":2.5}}`,
		`[1,2,3]`,
		` {"k" : "v" } `,
		`{"a":`, // invalid: error class must be stable
	}
	covered := map[string]bool{}
	for _, in := range inputs {
		applied, err := Metamorphic(jsonDec, []byte(in), JSONRewrites(), MetaOpts[any]{})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		for _, a := range applied {
			covered[a] = true
		}
	}
	for _, rw := range JSONRewrites() {
		if !covered[rw.Name] {
			t.Errorf("rewrite %s never applied to any test input", rw.Name)
		}
	}
}

func TestMetamorphicJSONRed(t *testing.T) {
	// Plant: decoder that exposes key order (returns keys in textual order).
	dec := func(b []byte) (string, error) {
		d := json.NewDecoder(bytes.NewReader(b))
		var keys []string
		depth := 0
		expectKey := false
		for {
			tok, err := d.Token()
			if err == io.EOF {
				return strings.Join(keys, ","), nil
			}
			if err != nil {
				return "", err
			}
			switch v := tok.(type) {
			case json.Delim:
				if v == '{' {
					depth++
					expectKey = true
					continue
				}
				if v == '}' {
					depth--
				}
			case string:
				if expectKey {
					keys = append(keys, v)
					expectKey = false
					continue
				}
			}
			if depth > 0 {
				expectKey = true
			}
		}
	}
	_, err := Metamorphic(dec, []byte(`{"a":1,"b":2}`), JSONRewrites(), MetaOpts[string]{})
	if err == nil || !strings.Contains(err.Error(), "json-reverse-key-order") {
		t.Fatalf("red (order-dependent decoder) must fail on the key-order rewrite, got %v", err)
	}
}

func TestMetamorphicCaveatedKeptOut(t *testing.T) {
	for _, rw := range JSONRewrites() {
		if rw.Caveat != "" {
			t.Errorf("default set holds caveated rewrite %s", rw.Name)
		}
	}
	if len(JSONRewritesCaveated()) == 0 {
		t.Fatal("caveated set is empty")
	}
	for _, rw := range append(append(JSONRewrites(), XMLRewrites()...), YAMLRewrites()...) {
		if rw.Rule == "" || rw.Name == "" || rw.Format == "" {
			t.Errorf("rewrite %+v lacks name, format or rule", rw.Name)
		}
	}
}

// xmlResolved renders a document with namespace prefixes resolved.
func xmlResolved(b []byte) (string, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	var sb strings.Builder
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return sb.String(), nil
		}
		if err != nil {
			return "", err
		}
		switch v := tok.(type) {
		case xml.StartElement:
			fmt.Fprintf(&sb, "<{%s}%s", v.Name.Space, v.Name.Local)
			var attrs []string
			for _, a := range v.Attr {
				if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
					continue
				}
				attrs = append(attrs, fmt.Sprintf("{%s}%s=%s", a.Name.Space, a.Name.Local, a.Value))
			}
			sort.Strings(attrs)
			sb.WriteString(strings.Join(attrs, " ") + ">")
		case xml.EndElement:
			fmt.Fprintf(&sb, "</{%s}%s>", v.Name.Space, v.Name.Local)
		case xml.CharData:
			if s := strings.TrimSpace(string(v)); s != "" {
				sb.WriteString(s)
			}
		}
	}
}

var literalTag = regexp.MustCompile(`<([A-Za-z_][\w:.-]*)`)

// Plant: a parser that treats a namespace prefix literally.
func xmlLiteralPrefix(b []byte) (string, error) {
	if _, err := xmlResolved(b); err != nil {
		return "", err
	}
	var names []string
	for _, m := range literalTag.FindAllSubmatch(b, -1) {
		names = append(names, string(m[1]))
	}
	return strings.Join(names, ","), nil
}

func TestMetamorphicXMLRedGreen(t *testing.T) {
	in := []byte(`<p:root xmlns:p="urn:example:p" id='1'><p:child p:attr="v">text &#65;</p:child><empty/></p:root>`)
	applied, err := Metamorphic(xmlResolved, in, XMLRewrites(), MetaOpts[string]{})
	if err != nil {
		t.Fatalf("green: %v", err)
	}
	if !contains(applied, "xml-rename-namespace-prefix") {
		t.Fatalf("prefix rewrite did not apply (applied: %v)", applied)
	}
	_, err = Metamorphic(xmlLiteralPrefix, in, XMLRewrites(), MetaOpts[string]{})
	if err == nil || !strings.Contains(err.Error(), "xml-rename-namespace-prefix") {
		t.Fatalf("red (literal prefix) must fail on the prefix rewrite, got %v", err)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestMetamorphicYAML(t *testing.T) {
	// Toy line-based "yaml" decoder: key: value pairs into a map; ignores
	// comments, blank lines and the document marker. Stable under the table.
	dec := func(b []byte) (map[string]string, error) {
		m := map[string]string{}
		for _, ln := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" || ln == "---" || strings.HasPrefix(ln, "#") {
				continue
			}
			k, v, ok := strings.Cut(ln, ":")
			if !ok {
				return nil, fmt.Errorf("syntax")
			}
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		return m, nil
	}
	applied, err := Metamorphic(dec, []byte("a: 1\nb: two\nc: x\n"), YAMLRewrites(), MetaOpts[map[string]string]{})
	if err != nil || len(applied) == 0 {
		t.Fatalf("applied=%v err=%v", applied, err)
	}
}

func TestMetamorphicErrorFlip(t *testing.T) {
	// Plant: decoder that rejects indented JSON.
	dec := func(b []byte) (any, error) {
		if bytes.Contains(b, []byte("\n  ")) {
			return nil, fmt.Errorf("unexpected indentation")
		}
		return jsonDec(b)
	}
	_, err := Metamorphic(dec, []byte(`{"a":1}`), JSONRewrites(), MetaOpts[any]{})
	if err == nil || !strings.Contains(err.Error(), "flipped success/failure") {
		t.Fatalf("got %v", err)
	}
}

func TestRewritesDoNotMutateInput(t *testing.T) {
	in := []byte(`{"a":1,"b":{"c":"é"}}`)
	orig := append([]byte(nil), in...)
	for _, rw := range append(JSONRewrites(), JSONRewritesCaveated()...) {
		rw.Apply(in)
		if !bytes.Equal(in, orig) {
			t.Fatalf("%s mutated its input", rw.Name)
		}
	}
}

// A rewrite that produces malformed text would be blamed on the library under
// test: every rewrite output must stay well-formed and decode to the same value
// under the standard library. (The demo run on a real JSON Schema loader found
// two such bugs in this table: \u escapes were re-escaped, and 2.5 became 2.5.0.)
func TestJSONRewritesStayWellFormed(t *testing.T) {
	inputs := []string{
		`{"a":1,"b":2.5,"c":-3e2,"d":1E+2,"e":"café \"q\" \\ \n","f":[0,10,-0.5,12]}`,
		`[1,[2,[3.25]],{"k":"Abc"}]`,
		`"just a string 123"`,
		`7`,
	}
	for _, rw := range append(JSONRewrites(), JSONRewritesCaveated()...) {
		for _, in := range inputs {
			out, ok := rw.Apply([]byte(in))
			if !ok {
				continue
			}
			var a, b any
			if err := json.Unmarshal([]byte(in), &a); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(out, &b); err != nil {
				t.Errorf("%s: output is not valid JSON for input %q: %v", rw.Name, in, err)
				continue
			}
			if !reflect.DeepEqual(a, b) {
				t.Errorf("%s: changed the value of %q", rw.Name, in)
			}
		}
	}
}

func TestXMLRewritesStayWellFormed(t *testing.T) {
	inputs := []string{
		`<p:root xmlns:p="urn:x" a='1'><p:c b="2">t &#65; u</p:c><e/></p:root>`,
		`<a><b>x</b><c attr="v"/></a>`,
	}
	for _, rw := range XMLRewrites() {
		for _, in := range inputs {
			out, ok := rw.Apply([]byte(in))
			if !ok {
				continue
			}
			want, err1 := xmlResolved([]byte(in))
			got, err2 := xmlResolved(out)
			if err1 != nil || err2 != nil || want != got {
				t.Errorf("%s: %v %v changed or broke %q", rw.Name, err1, err2, in)
			}
		}
	}
}

func TestMetamorphicOnlyValid(t *testing.T) {
	// Plant: a decoder that fails on any text beginning with '#', which the
	// leading-comment rewrite repairs or breaks depending on the input.
	dec := func(b []byte) (string, error) {
		if len(b) > 0 && b[0] == ':' {
			return "", fmt.Errorf("bad")
		}
		return string(bytes.TrimLeft(b, "# oraclekit\n")), nil
	}
	in := []byte(": x")
	if _, err := Metamorphic(dec, in, YAMLRewrites(), MetaOpts[string]{}); err == nil {
		t.Fatal("without OnlyValid the repaired input should be flagged")
	}
	if ap, err := Metamorphic(dec, in, YAMLRewrites(), MetaOpts[string]{OnlyValid: true}); err != nil || len(ap) != 0 {
		t.Fatalf("OnlyValid must skip malformed input: %v %v", ap, err)
	}
}
