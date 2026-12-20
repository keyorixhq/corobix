package oraclekit

import (
	"bytes"
	"regexp"
	"strings"
)

var (
	yamlBlockScalar = regexp.MustCompile(`[|>][-+0-9]*\s*(#.*)?$`)
	yamlTopKey      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\- ]*:( |$)`)
)

// yamlSimple reports whether src (block entries only, no bare scalar lines) avoids the constructs the textual YAML
// rewrites cannot handle safely: tabs, CR, block scalars, quoted or flow
// scalars that may span lines, anchors, aliases, tags, directives, complex
// keys and document markers. Rewrites stay applicable to ordinary
// configuration-shaped documents only.
func yamlSimple(src []byte) bool {
	if bytes.ContainsAny(src, "\t\r&*!%?\x00") || bytes.HasPrefix(src, []byte("\xef\xbb\xbf")) {
		return false
	}
	prevInd, prevT := -1, ""
	for _, ln := range strings.Split(string(src), "\n") {
		t := strings.TrimSpace(ln)
		if t != "" && !strings.HasPrefix(t, "#") {
			ind := len(ln) - len(strings.TrimLeft(ln, " "))
			// A deeper line after a scalar entry (not after "key:" or a bare
			// "-") continues that scalar even when it starts with "- ".
			isMap := func(x string) bool { return strings.Contains(x, ": ") || strings.HasSuffix(x, ":") }
			if prevInd >= 0 && ind > prevInd && prevT != "-" && !strings.HasSuffix(prevT, ":") && (!isMap(prevT) || !isMap(t)) {
				return false
			}
			prevInd, prevT = ind, t
		}
		if t == "---" || t == "..." || strings.HasPrefix(t, "--- ") {
			return false
		}
		if yamlBlockScalar.MatchString(ln) {
			return false
		}
		if strings.Count(ln, `"`)%2 != 0 || strings.Count(ln, "'")%2 != 0 {
			return false
		}
		if strings.ContainsAny(ln, "[]{}") {
			return false // keep flow collections out: they may span lines
		}
		// Every content line must open a block entry. A bare line is a plain
		// scalar or the continuation of one, where indentation and spacing are
		// part of the value (the folded text keeps interior spaces).
		if t != "" && !strings.HasPrefix(t, "#") && t != "-" && !strings.HasPrefix(t, "- ") &&
			!strings.Contains(t, ": ") && !strings.HasSuffix(t, ":") {
			return false
		}
	}
	return true
}

var yamlPlainWordKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

var yamlResolvable = map[string]bool{
	"null": true, "true": true, "false": true, "yes": true, "no": true,
	"on": true, "off": true, "y": true, "n": true, "inf": true, "nan": true,
}

// hasContent reports whether src has a line that is neither blank nor a comment.
func hasContent(src []byte) bool {
	for _, ln := range strings.Split(string(src), "\n") {
		t := strings.TrimSpace(ln)
		if t != "" && !strings.HasPrefix(t, "#") {
			return true
		}
	}
	return false
}

// YAMLRewrites is the default table for YAML 1.2 block-style documents. The
// rewrites are textual and skip any input that yamlSimple rejects.
func YAMLRewrites() []Rewrite {
	return []Rewrite{
		{
			Name: "yaml-leading-comment", Format: "yaml",
			Rule: "YAML 1.2 s6.6: comments are a presentation detail and must not affect the serialization tree or the representation",
			Apply: func(s []byte) ([]byte, bool) {
				// A byte order mark (UTF-8 or UTF-16) selects the stream encoding;
				// text in front of it changes that, so such inputs are skipped.
				if bytes.HasPrefix(s, []byte("\xef\xbb\xbf")) || bytes.HasPrefix(s, []byte("\xfe\xff")) || bytes.HasPrefix(s, []byte("\xff\xfe")) {
					return nil, false
				}
				// Tabs are accepted or refused depending on position by several
				// parsers; that is a separate question from comment neutrality.
				if bytes.IndexByte(s, '\t') >= 0 {
					return nil, false
				}
				return append([]byte("# oraclekit\n"), s...), true
			},
		},
		{
			Name: "yaml-explicit-document-start", Format: "yaml",
			Rule: "YAML 1.2 s9.1.3: the --- marker of a bare document is optional (skipped when the stream holds no content: an empty stream has zero documents, '---' makes one)",
			Apply: func(s []byte) ([]byte, bool) {
				if !yamlSimple(s) || !hasContent(s) {
					return nil, false
				}
				return append([]byte("---\n"), s...), true
			},
		},
		{
			Name: "yaml-crlf-line-breaks", Format: "yaml",
			Rule: "YAML 1.2 s5.4: CR LF is a single line break equivalent to LF",
			Apply: func(s []byte) ([]byte, bool) {
				if !yamlSimple(s) || !bytes.Contains(s, []byte("\n")) {
					return nil, false
				}
				return bytes.ReplaceAll(s, []byte("\n"), []byte("\r\n")), true
			},
		},
		{
			Name: "yaml-double-indentation", Format: "yaml",
			Rule: "YAML 1.2 s6.1: the amount of indentation is a presentation detail as long as nesting is preserved; every column is doubled, including the content column after '- '",
			Apply: func(s []byte) ([]byte, bool) {
				if !yamlSimple(s) {
					return nil, false
				}
				lines := strings.Split(string(s), "\n")
				changed := false
				for i, ln := range lines {
					t := strings.TrimLeft(ln, " ")
					ind := len(ln) - len(t)
					var b strings.Builder
					b.WriteString(strings.Repeat(" ", ind*2))
					for strings.HasPrefix(t, "- ") {
						k := 0
						rest := t[1:]
						for k < len(rest) && rest[k] == ' ' {
							k++
						}
						b.WriteString("-" + strings.Repeat(" ", 1+2*k))
						t = rest[k:]
					}
					b.WriteString(t)
					if b.String() != ln {
						changed = true
					}
					lines[i] = b.String()
				}
				return []byte(strings.Join(lines, "\n")), changed
			},
		},
		{
			Name: "yaml-reverse-top-level-key-order", Format: "yaml",
			Rule: "YAML 1.2 s3.2.1.1 and s3.2.2.1: mapping key order is a serialization detail and must not be conveyed by the representation (skipped on duplicate keys, comments and top-level sequences)",
			Apply: func(s []byte) ([]byte, bool) {
				if !yamlSimple(s) {
					return nil, false
				}
				text := strings.TrimRight(string(s), "\n")
				var entries [][]string
				seen := map[string]bool{}
				for _, ln := range strings.Split(text, "\n") {
					switch {
					case ln == "" || ln[0] == ' ':
						if len(entries) == 0 {
							return nil, false
						}
						entries[len(entries)-1] = append(entries[len(entries)-1], ln)
					case yamlTopKey.MatchString(ln):
						key := ln[:strings.Index(ln, ":")]
						// Keys that a resolver may turn into numbers, booleans or
						// null (0000 and 0, yes and true) can collide after
						// resolution, and last-key-wins then depends on order.
						if !yamlPlainWordKey.MatchString(key) || yamlResolvable[strings.ToLower(key)] {
							return nil, false
						}
						if seen[key] {
							return nil, false
						}
						seen[key] = true
						entries = append(entries, []string{ln})
					default:
						return nil, false
					}
				}
				if len(entries) < 2 {
					return nil, false
				}
				var out []string
				for i := len(entries) - 1; i >= 0; i-- {
					out = append(out, entries[i]...)
				}
				return []byte(strings.Join(out, "\n") + "\n"), true
			},
		},
	}
}
