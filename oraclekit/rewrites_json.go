package oraclekit

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// JSONRewrites is the default table for JSON (RFC 8259). Every entry is
// neutral for any decoder that follows the RFC.
func JSONRewrites() []Rewrite {
	return []Rewrite{
		{
			Name: "json-surround-whitespace", Format: "json",
			Rule: "RFC 8259 s2: insignificant whitespace is allowed before and after any structural token and the value",
			Apply: func(s []byte) ([]byte, bool) {
				if !json.Valid(s) {
					return nil, false // whitespace can land inside a truncated string or token
				}
				out := append([]byte(" \t\r\n"), s...)
				return append(out, " \n\t"...), true
			},
		},
		{
			Name: "json-indent", Format: "json",
			Rule: "RFC 8259 s2: whitespace between tokens is insignificant",
			Apply: func(s []byte) ([]byte, bool) {
				var b bytes.Buffer
				if !json.Valid(s) || json.Indent(&b, s, "", "  ") != nil {
					return nil, false
				}
				return b.Bytes(), true
			},
		},
		{
			Name: "json-compact", Format: "json",
			Rule: "RFC 8259 s2: whitespace between tokens is insignificant",
			Apply: func(s []byte) ([]byte, bool) {
				var b bytes.Buffer
				if !json.Valid(s) || json.Compact(&b, s) != nil {
					return nil, false
				}
				return b.Bytes(), true
			},
		},
		{
			Name: "json-reverse-key-order", Format: "json",
			Rule: "RFC 8259 s4: an object is an unordered collection of name/value pairs (skipped when a name repeats: s4 makes duplicates unpredictable)",
			Apply: func(s []byte) ([]byte, bool) {
				if !json.Valid(s) {
					return nil, false
				}
				r := &jsonScan{s: s}
				out, ok := r.value()
				if !ok || r.dup {
					return nil, false
				}
				return out, r.changed
			},
		},
		{
			Name: "json-escape-ascii-in-strings", Format: "json",
			Rule: "RFC 8259 s7: any character may be written as a \\uXXXX escape; the escaped and literal spellings are the same string",
			Apply: func(s []byte) ([]byte, bool) {
				if !json.Valid(s) {
					return nil, false
				}
				var b bytes.Buffer
				in, esc, changed := false, false, false
				skip := 0 // hex digits of a \uXXXX escape that are copied verbatim
				for _, c := range s {
					switch {
					case !in:
						if c == '"' {
							in = true
						}
						b.WriteByte(c)
					case skip > 0:
						skip--
						b.WriteByte(c)
					case esc:
						esc = false
						if c == 'u' {
							skip = 4
						}
						b.WriteByte(c)
					case c == '\\':
						esc = true
						b.WriteByte(c)
					case c == '"':
						in = false
						b.WriteByte(c)
					case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9':
						fmt.Fprintf(&b, `\u%04x`, c)
						changed = true
					default:
						b.WriteByte(c)
					}
				}
				return b.Bytes(), changed
			},
		},
	}
}

// JSONRewritesCaveated are neutral by the RFC grammar but depend on how the
// decoder maps numbers; use only when numbers are decoded as float64 or
// json.Number-like values.
func JSONRewritesCaveated() []Rewrite {
	return []Rewrite{{
		Name: "json-integer-fraction-zero", Format: "json",
		Rule:   "RFC 8259 s6: a number is a decimal literal; 12 and 12.0 denote the same value",
		Caveat: "decoder treats numbers as floating point (typed integer targets may legitimately reject 12.0)",
		Apply: func(s []byte) ([]byte, bool) {
			if !json.Valid(s) {
				return nil, false
			}
			var b bytes.Buffer
			in, esc, changed := false, false, false
			for i := 0; i < len(s); i++ {
				c := s[i]
				b.WriteByte(c)
				switch {
				case in && esc:
					esc = false
				case in && c == '\\':
					esc = true
				case in && c == '"':
					in = false
				case !in && c == '"':
					in = true
				case !in && c >= '0' && c <= '9':
					j := i + 1
					for j < len(s) && s[j] >= '0' && s[j] <= '9' {
						b.WriteByte(s[j])
						j++
					}
					if j < len(s) && (s[j] == '.' || s[j] == 'e' || s[j] == 'E') {
						// A fraction or exponent follows: copy the whole number verbatim.
						for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] == '.' || s[j] == 'e' || s[j] == 'E' || s[j] == '+' || s[j] == '-') {
							b.WriteByte(s[j])
							j++
						}
					} else {
						b.WriteString(".0")
						changed = true
					}
					i = j - 1
				}
			}
			return b.Bytes(), changed
		},
	}}
}

// jsonScan is a span-preserving walker over valid JSON used to reorder object
// members without touching anything else.
type jsonScan struct {
	s       []byte
	i       int
	dup     bool
	changed bool
}

func (r *jsonScan) ws() {
	for r.i < len(r.s) && (r.s[r.i] == ' ' || r.s[r.i] == '\t' || r.s[r.i] == '\n' || r.s[r.i] == '\r') {
		r.i++
	}
}

func (r *jsonScan) str() []byte {
	start := r.i
	r.i++ // opening quote
	for r.i < len(r.s) {
		switch r.s[r.i] {
		case '\\':
			r.i += 2
			continue
		case '"':
			r.i++
			return r.s[start:r.i]
		}
		r.i++
	}
	return r.s[start:]
}

// value returns the (possibly reordered) bytes of the value at r.i.
func (r *jsonScan) value() ([]byte, bool) {
	r.ws()
	if r.i >= len(r.s) {
		return nil, false
	}
	switch c := r.s[r.i]; { //nolint:staticcheck // cases mix ranges and single bytes
	case c == '{':
		r.i++
		type member struct{ key, raw []byte }
		var ms []member
		seen := map[string]bool{}
		r.ws()
		if r.s[r.i] == '}' {
			r.i++
			return []byte("{}"), true
		}
		for {
			r.ws()
			key := r.str()
			if seen[string(key)] {
				r.dup = true
			}
			seen[string(key)] = true
			r.ws()
			r.i++ // ':'
			v, ok := r.value()
			if !ok {
				return nil, false
			}
			ms = append(ms, member{key, v})
			r.ws()
			if r.s[r.i] == ',' {
				r.i++
				continue
			}
			r.i++ // '}'
			break
		}
		var b bytes.Buffer
		b.WriteByte('{')
		for k := len(ms) - 1; k >= 0; k-- {
			if k != len(ms)-1 {
				b.WriteByte(',')
			}
			b.Write(ms[k].key)
			b.WriteByte(':')
			b.Write(ms[k].raw)
		}
		b.WriteByte('}')
		if len(ms) > 1 {
			r.changed = true
		}
		return b.Bytes(), true
	case c == '[':
		r.i++
		var b bytes.Buffer
		b.WriteByte('[')
		r.ws()
		if r.s[r.i] == ']' {
			r.i++
			return []byte("[]"), true
		}
		for first := true; ; first = false {
			if !first {
				b.WriteByte(',')
			}
			v, ok := r.value()
			if !ok {
				return nil, false
			}
			b.Write(v)
			r.ws()
			if r.s[r.i] == ',' {
				r.i++
				continue
			}
			r.i++ // ']'
			break
		}
		b.WriteByte(']')
		return b.Bytes(), true
	case c == '"':
		return append([]byte(nil), r.str()...), true
	default:
		start := r.i
		for r.i < len(r.s) && !bytes.ContainsRune([]byte(" \t\r\n,]}"), rune(r.s[r.i])) {
			r.i++
		}
		return append([]byte(nil), r.s[start:r.i]...), true
	}
}
