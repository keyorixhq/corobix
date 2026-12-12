package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// ReadCorpusValues decodes the []byte/string values of a "go test fuzz v1" corpus
// file. The bytes stay in memory for redaction and the literal check; they are
// never printed or stored.
func ReadCorpusValues(file string) ([][]byte, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "go test fuzz v1" {
		return nil, fmt.Errorf("%s is not a go fuzz corpus file", file)
	}
	var vals [][]byte
	for _, l := range lines[1:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		e, err := parser.ParseExpr(l)
		if err != nil {
			return nil, fmt.Errorf("corpus line does not parse: %v", err)
		}
		if c, ok := e.(*ast.CallExpr); ok && len(c.Args) == 1 {
			if lit, ok := c.Args[0].(*ast.BasicLit); ok && (lit.Kind == token.STRING || lit.Kind == token.CHAR) {
				if s, err := strconv.Unquote(lit.Value); err == nil {
					vals = append(vals, []byte(s))
				}
			}
		}
	}
	return vals, nil
}

var builtinIdent = map[string]bool{"len": true, "cap": true, "panic": true, "nil": true, "true": true, "false": true,
	"append": true, "make": true, "new": true, "copy": true, "string": true, "byte": true, "int": true, "error": true}

// scanLine tokenizes one source line; scanner errors on partial lines are ignored.
func scanLine(line string, f func(tok token.Token, lit string)) {
	var s scanner.Scanner
	fs := token.NewFileSet()
	src := []byte(line)
	s.Init(fs.AddFile("", fs.Base(), len(src)), src, func(token.Position, string) {}, 0)
	for {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			return
		}
		f(tok, lit)
	}
}

func idents(line string) map[string]bool {
	m := map[string]bool{}
	scanLine(line, func(tok token.Token, lit string) {
		if tok == token.IDENT && !builtinIdent[lit] {
			m[lit] = true
		}
	})
	return m
}

var recoverRe = regexp.MustCompile(`\brecover\s*\(`)

// Suspicion lists why a patch that passes verification still needs a human. These
// are heuristics, see the README for what they do not catch.
func Suspicion(fps []FilePatch, repro [][]byte) []string {
	var flags []string
	var removedChecks, added []string
	for _, f := range fps {
		for _, h := range f.Hunks {
			for _, l := range h.Lines {
				t := strings.TrimSpace(l[1:])
				switch l[0] {
				case '-':
					if strings.HasPrefix(t, "if ") || strings.HasPrefix(t, "return") || strings.Contains(t, "panic(") {
						removedChecks = append(removedChecks, t)
					}
				case '+':
					if t != "" && !strings.HasPrefix(t, "//") {
						added = append(added, t)
					}
				}
			}
		}
	}
	for _, a := range added {
		if recoverRe.MatchString(a) {
			flags = append(flags, "adds-recover")
			break
		}
	}
	if len(removedChecks) > 0 {
		addedIDs := map[string]bool{}
		for _, a := range added {
			for k := range idents(a) {
				addedIDs[k] = true
			}
		}
		shared := false
		for _, r := range removedChecks {
			for k := range idents(r) {
				shared = shared || addedIDs[k]
			}
		}
		if (len(added) == 0) || (!shared && len(addedIDs) > 0 && anyIdents(removedChecks)) {
			flags = append(flags, "deletes-or-weakens-check")
		}
	}
	for _, a := range added {
		for _, v := range literalsOf(a) {
			if hit := reproMatch(v, repro); hit != "" {
				flags = append(flags, "special-cases-reproducer(literal sha256:"+hit[:16]+")")
				return flags
			}
		}
	}
	return flags
}

func anyIdents(lines []string) bool {
	for _, l := range lines {
		if len(idents(l)) > 0 {
			return true
		}
	}
	return false
}

// literalsOf returns the string/char literals of a line and runs of consecutive
// byte-sized integer/char literals ([]byte{0x05, 'a'}).
func literalsOf(line string) [][]byte {
	var out [][]byte
	var run []byte
	flush := func() {
		if len(run) > 1 {
			out = append(out, run)
		}
		run = nil
	}
	scanLine(line, func(tok token.Token, lit string) {
		switch tok {
		case token.STRING:
			if s, err := strconv.Unquote(lit); err == nil {
				out = append(out, []byte(s))
			}
			flush()
		case token.CHAR, token.INT:
			if tok == token.CHAR {
				if s, err := strconv.Unquote(lit); err == nil && len(s) > 0 {
					run = append(run, s[0])
				}
			} else if n, err := strconv.ParseUint(lit, 0, 8); err == nil {
				run = append(run, byte(n))
			}
		case token.COMMA:
		default:
			flush()
		}
	})
	flush()
	return out
}

// reproMatch returns the sha256 of lit if it equals a reproducer value (2+ bytes) or
// is a 4+ byte piece of one.
func reproMatch(lit []byte, repro [][]byte) string {
	for _, r := range repro {
		if (len(lit) >= 2 && bytes.Equal(lit, r)) || (len(lit) >= 4 && bytes.Contains(r, lit)) {
			h := sha256.Sum256(lit)
			return hex.EncodeToString(h[:])
		}
	}
	return ""
}
