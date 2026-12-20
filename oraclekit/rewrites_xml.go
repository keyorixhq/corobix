package oraclekit

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

type xmlTok struct {
	tok        xml.Token
	start, end int
}

// xmlSpans tokenises src with RawToken and returns every token with its byte
// span, or false if src is not well-formed enough to tokenise to the end.
func xmlSpans(src []byte) ([]xmlTok, bool) {
	d := xml.NewDecoder(bytes.NewReader(src))
	d.Strict = true
	var out []xmlTok
	for {
		start := int(d.InputOffset())
		t, err := d.RawToken()
		if err != nil {
			return out, errors.Is(err, io.EOF)
		}
		out = append(out, xmlTok{xml.CopyToken(t), start, int(d.InputOffset())})
	}
}

// XMLRewrites is the default table for XML 1.0 + Namespaces in XML.
func XMLRewrites() []Rewrite {
	return []Rewrite{
		{
			Name: "xml-trailing-whitespace", Format: "xml",
			Rule: "XML 1.0 s2.1 production [1] document ::= prolog element Misc*; Misc includes S, so whitespace after the root element is allowed",
			Apply: func(s []byte) ([]byte, bool) {
				return append(append([]byte(nil), s...), " \n"...), true
			},
		},
		{
			Name: "xml-tag-whitespace", Format: "xml",
			Rule: "XML 1.0 s3.1 productions [40] STag and [42] ETag: optional S before the closing > or />",
			Apply: func(s []byte) ([]byte, bool) {
				toks, ok := xmlSpans(s)
				if !ok {
					return nil, false
				}
				return rebuild(s, toks, func(t xmlTok, raw []byte) []byte {
					switch t.tok.(type) {
					case xml.StartElement, xml.EndElement:
						if len(raw) == 0 || raw[len(raw)-1] != '>' {
							return raw // synthetic end tag of <e/> has no span
						}
						if bytes.HasSuffix(raw, []byte("/>")) {
							return append(append([]byte(nil), raw[:len(raw)-2]...), " />"...)
						}
						return append(append([]byte(nil), raw[:len(raw)-1]...), " >"...)
					}
					return raw
				})
			},
		},
		{
			Name: "xml-attribute-quote-style", Format: "xml",
			Rule: "XML 1.0 s3.1 production [10] AttValue: either \" or ' delimits the value (values containing ' are left alone)",
			Apply: func(s []byte) ([]byte, bool) {
				toks, ok := xmlSpans(s)
				if !ok {
					return nil, false
				}
				return rebuild(s, toks, func(t xmlTok, raw []byte) []byte {
					if _, is := t.tok.(xml.StartElement); !is {
						return raw
					}
					return swapQuotes(raw)
				})
			},
		},
		{
			Name: "xml-expand-empty-element", Format: "xml",
			Rule: "XML 1.0 s3.1: an empty-element tag <a/> is equivalent to <a></a>",
			Apply: func(s []byte) ([]byte, bool) {
				toks, ok := xmlSpans(s)
				if !ok {
					return nil, false
				}
				return rebuild(s, toks, func(t xmlTok, raw []byte) []byte {
					se, is := t.tok.(xml.StartElement)
					if !is || !bytes.HasSuffix(raw, []byte("/>")) {
						return raw
					}
					name := se.Name.Local
					if se.Name.Space != "" {
						name = se.Name.Space + ":" + name // RawToken keeps the prefix in Space
					}
					return []byte(string(raw[:len(raw)-2]) + "></" + name + ">")
				})
			},
		},
		{
			Name: "xml-char-reference", Format: "xml",
			Rule: "XML 1.0 s4.1 and s4.4: a character reference &#N; in content is replaced by the character it names (CDATA sections and comments are left alone)",
			Apply: func(s []byte) ([]byte, bool) {
				toks, ok := xmlSpans(s)
				if !ok {
					return nil, false
				}
				return rebuild(s, toks, func(t xmlTok, raw []byte) []byte {
					if _, is := t.tok.(xml.CharData); !is || bytes.HasPrefix(raw, []byte("<![CDATA[")) {
						return raw
					}
					var b bytes.Buffer
					for i := 0; i < len(raw); i++ {
						c := raw[i]
						if c == '&' { // copy an existing reference unchanged
							j := bytes.IndexByte(raw[i:], ';')
							if j > 0 {
								b.Write(raw[i : i+j+1])
								i += j
								continue
							}
						}
						if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
							fmt.Fprintf(&b, "&#%d;", c)
						} else {
							b.WriteByte(c)
						}
					}
					return b.Bytes()
				})
			},
		},
		{
			Name: "xml-rename-namespace-prefix", Format: "xml",
			Rule:  "Namespaces in XML 1.0 s2.1 and s3: a prefix is only a local binding to a namespace name; consistently renaming a declared prefix does not change the expanded names (skipped when the prefix text occurs in attribute values or content, where it could be a QName)",
			Apply: renamePrefix,
		},
	}
}

// rebuild reassembles src applying f to each token's raw bytes. It reports
// false if nothing changed.
func rebuild(src []byte, toks []xmlTok, f func(xmlTok, []byte) []byte) ([]byte, bool) {
	var b bytes.Buffer
	pos, changed := 0, false
	for _, t := range toks {
		b.Write(src[pos:t.start])
		raw := src[t.start:t.end]
		out := f(t, raw)
		if !bytes.Equal(out, raw) {
			changed = true
		}
		b.Write(out)
		pos = t.end
	}
	b.Write(src[pos:])
	return b.Bytes(), changed
}

// swapQuotes turns "v" into 'v' inside a start tag when v has no apostrophe.
func swapQuotes(tag []byte) []byte {
	out := append([]byte(nil), tag...)
	i := 0
	for i < len(out) {
		q := out[i]
		if q != '"' {
			i++
			continue
		}
		j := bytes.IndexByte(out[i+1:], '"')
		if j < 0 {
			break
		}
		if !bytes.ContainsRune(out[i+1:i+1+j], '\'') {
			out[i], out[i+1+j] = '\'', '\''
		}
		i += j + 2
	}
	return out
}

func renamePrefix(s []byte) ([]byte, bool) {
	toks, ok := xmlSpans(s)
	if !ok {
		return nil, false
	}
	var prefix string
	for _, t := range toks {
		if se, is := t.tok.(xml.StartElement); is {
			for _, a := range se.Attr {
				if a.Name.Space == "xmlns" && a.Name.Local != "xml" {
					prefix = a.Name.Local
				}
			}
		}
		if prefix != "" {
			break
		}
	}
	if prefix == "" {
		return nil, false
	}
	// The prefix text must not appear as a QName candidate in values/content.
	needle := prefix + ":"
	for _, t := range toks {
		switch v := t.tok.(type) {
		case xml.CharData:
			if strings.Contains(string(v), needle) {
				return nil, false
			}
		case xml.StartElement:
			for _, a := range v.Attr {
				if strings.Contains(a.Value, needle) {
					return nil, false
				}
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
			return nil, false
		}
	}
	renamed := prefix + "x"
	return rebuild(s, toks, func(t xmlTok, raw []byte) []byte {
		switch t.tok.(type) {
		case xml.StartElement, xml.EndElement:
			return renameInTag(raw, prefix, renamed)
		}
		return raw
	})
}

// renameInTag renames the element prefix, attribute prefixes and the xmlns
// declaration of one tag, scanning outside quoted values only.
func renameInTag(tag []byte, from, to string) []byte {
	var b bytes.Buffer
	var q byte
	for i := 0; i < len(tag); {
		c := tag[i]
		if q != 0 {
			b.WriteByte(c)
			if c == q {
				q = 0
			}
			i++
			continue
		}
		if c == '"' || c == '\'' {
			q = c
			b.WriteByte(c)
			i++
			continue
		}
		prevOK := i > 0 && (tag[i-1] == '<' || tag[i-1] == '/' || tag[i-1] == ' ' || tag[i-1] == '\t' || tag[i-1] == '\n' || tag[i-1] == '\r')
		if prevOK && bytes.HasPrefix(tag[i:], []byte(from+":")) {
			b.WriteString(to + ":")
			i += len(from) + 1
			continue
		}
		if bytes.HasPrefix(tag[i:], []byte("xmlns:"+from+"=")) && prevOK {
			b.WriteString("xmlns:" + to + "=")
			i += len("xmlns:" + from + "=")
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.Bytes()
}
