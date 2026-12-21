package harness

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Token seeds: the literals a parser compares its input against (switch cases,
// == and != operands, keys of map tables, arguments of strings.HasPrefix and its
// relatives) are the tokens the code reacts to. Go native fuzzing has no
// dictionary, so the only way to hand them to the fuzzer is as starting inputs.
// The rules are generic: nothing here knows a module, a function or a format.

const (
	// MaxTokenSeeds is the most extra starting inputs token seeds add to a target.
	MaxTokenSeeds = 64
	// MaxTokenSeedBytes is the size cap of one token seed.
	MaxTokenSeedBytes = 512

	maxTokenLen   = 48 // longer literals are messages, not tokens
	maxTokens     = 24 // tokens that take part in composition
	maxSourceSize = 1 << 20
	maxSourceFile = 400 // files read per package, so generation stays fast
)

// tokenSeparators are the fixed joiners of two or three tokens.
var tokenSeparators = []string{" ", "\n", ",", ":"}

// ExtractTokens returns the tokens the non-test Go files of pkgDir and of its
// direct sub-directories compare against, most frequent first, ties by value.
func ExtractTokens(pkgDir string) []string {
	var files []string
	add := func(dir string) {
		m, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		sort.Strings(m)
		for _, f := range m {
			if !strings.HasSuffix(f, "_test.go") {
				files = append(files, f)
			}
		}
	}
	add(pkgDir)
	if ents, err := os.ReadDir(pkgDir); err == nil {
		for _, e := range ents {
			n := e.Name()
			if !e.IsDir() || n == "testdata" || n == "vendor" || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") {
				continue
			}
			add(filepath.Join(pkgDir, n))
		}
	}
	if len(files) > maxSourceFile {
		files = files[:maxSourceFile]
	}
	count := map[string]int{}
	fset := token.NewFileSet()
	for _, f := range files {
		if st, err := os.Stat(f); err != nil || st.Size() > maxSourceSize {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			continue
		}
		collectTokens(af, count)
	}
	toks := make([]string, 0, len(count))
	for t := range count {
		toks = append(toks, t)
	}
	sort.Slice(toks, func(i, j int) bool {
		if count[toks[i]] != count[toks[j]] {
			return count[toks[i]] > count[toks[j]]
		}
		return toks[i] < toks[j]
	})
	return interleave(toks)
}

// interleave puts two multi-character tokens (keywords) after every single-character
// one (lexer punctuation, which is the most frequent and would take every slot),
// each group keeping its rank.
func interleave(toks []string) []string {
	var words, chars []string
	for _, t := range toks {
		if utf8.RuneCountInString(t) <= 1 {
			chars = append(chars, t)
		} else {
			words = append(words, t)
		}
	}
	out := make([]string, 0, len(toks))
	for len(words) > 0 || len(chars) > 0 {
		for k := 0; k < 2 && len(words) > 0; k++ {
			out = append(out, words[0])
			words = words[1:]
		}
		if len(chars) > 0 {
			out = append(out, chars[0])
			chars = chars[1:]
		}
	}
	return out
}

// litToken returns the token a string, rune or byte literal stands for.
func litToken(e ast.Expr) (string, bool) {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			break
		}
		e = p.X
	}
	// byte('x') and string('x') style conversions
	if c, ok := e.(*ast.CallExpr); ok && len(c.Args) == 1 {
		if id, ok := c.Fun.(*ast.Ident); ok && (id.Name == "byte" || id.Name == "rune" || id.Name == "string") {
			e = c.Args[0]
		}
	}
	bl, ok := e.(*ast.BasicLit)
	if !ok {
		return "", false
	}
	var s string
	switch bl.Kind {
	case token.STRING:
		v, err := strconv.Unquote(bl.Value)
		if err != nil {
			return "", false
		}
		s = v
	case token.CHAR:
		r, mb, tail, err := strconv.UnquoteChar(bl.Value[1:len(bl.Value)-1], '\'')
		if err != nil || tail != "" {
			return "", false
		}
		if mb || r > 0x7f {
			s = string(r)
		} else {
			s = string([]byte{byte(r)})
		}
	default:
		return "", false
	}
	return s, tokenShaped(s)
}

// tokenShaped keeps short, printable literals; control bytes other than tab and
// line breaks, long text and sentences (error messages) are not tokens.
func tokenShaped(s string) bool {
	if s == "" || len(s) > maxTokenLen || !utf8.ValidString(s) {
		return false
	}
	if strings.Count(s, " ") > 2 {
		return false
	}
	for _, r := range s {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
		if r == 0x7f {
			return false
		}
	}
	return true
}

// cmpFuncs are package-level functions whose literal argument is compared with the input.
var cmpFuncs = map[string]bool{
	"HasPrefix": true, "HasSuffix": true, "Contains": true, "EqualFold": true,
	"Index": true, "IndexByte": true, "IndexRune": true, "TrimPrefix": true,
	"TrimSuffix": true, "Count": true, "ContainsRune": true,
}

func collectTokens(af *ast.File, count map[string]int) {
	// A literal the code compares the input with (case, ==, HasPrefix) weighs more than a
	// member of a table: tables can be huge (character entities) and would drown the rest.
	note := func(e ast.Expr, w int) {
		if s, ok := litToken(e); ok {
			count[s] += w
		}
	}
	ast.Inspect(af, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CaseClause:
			for _, e := range x.List {
				note(e, 2)
			}
		case *ast.BinaryExpr:
			if x.Op == token.EQL || x.Op == token.NEQ {
				note(x.X, 2)
				note(x.Y, 2)
			}
		case *ast.CompositeLit:
			switch t := x.Type.(type) {
			case *ast.MapType:
				for _, el := range x.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						note(kv.Key, 1)
					}
				}
			case *ast.ArrayType:
				// a table of keywords: []string{"if", "else", ...}; one entry alone is not a table
				if id, ok := t.Elt.(*ast.Ident); ok && id.Name == "string" && len(x.Elts) >= 2 {
					for _, el := range x.Elts {
						note(el, 1)
					}
				}
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if pk, ok := sel.X.(*ast.Ident); ok && (pk.Name == "strings" || pk.Name == "bytes") && cmpFuncs[sel.Sel.Name] {
					for _, a := range x.Args {
						note(a, 2)
					}
				}
			}
		}
		return true
	})
}

// TokenSeeds composes starting inputs from the tokens of the package: single
// tokens, quote- and bracket-wrapped tokens, pairs and triples joined by a small
// fixed set of separators. Deterministic, at most MaxTokenSeeds seeds of at most
// MaxTokenSeedBytes bytes each.
func TokenSeeds(pkgDir string) [][]byte {
	return ComposeTokenSeeds(ExtractTokens(pkgDir))
}

// ComposeTokenSeeds is the composition half of TokenSeeds, on a ranked token list.
func ComposeTokenSeeds(toks []string) [][]byte {
	if len(toks) > maxTokens {
		toks = toks[:maxTokens]
	}
	var out [][]byte
	seen := map[string]bool{}
	add := func(s string) bool {
		if len(out) >= MaxTokenSeeds || len(s) > MaxTokenSeedBytes || s == "" || seen[s] {
			return false
		}
		seen[s] = true
		out = append(out, []byte(s))
		return true
	}
	n := len(toks)
	// Budget: the groups are interleaved by quota so that every kind is present even
	// when there are many tokens. Unused quota rolls over to the next group.
	quota := []int{16, 10, 20, 18}
	// 1. single tokens
	used := 0
	for _, t := range toks {
		if used >= quota[0] {
			break
		}
		if add(t) {
			used++
		}
	}
	// 2. wrapped single tokens, the most frequent first: "t", [t], {t}, (t), <t>
	wraps := [][2]string{{`"`, `"`}, {"[", "]"}, {"{", "}"}, {"(", ")"}, {"<", ">"}}
	used = 0
	for i := 0; i < n && used < quota[1]+(quota[0]-minInt(n, quota[0])); i++ {
		w := wraps[i%len(wraps)]
		if add(w[0] + toks[i] + w[1]) {
			used++
		}
	}
	// 3. pairs of neighbours in rank, separator chosen by position
	used = 0
	for i := 0; i+1 < n && used < quota[2]; i++ {
		sep := tokenSeparators[i%len(tokenSeparators)]
		if add(toks[i] + sep + toks[i+1]) {
			used++
		}
		if used < quota[2] && i+2 < n {
			sep2 := tokenSeparators[(i+1)%len(tokenSeparators)]
			if add(toks[i] + sep2 + toks[i+2]) {
				used++
			}
		}
	}
	// 4. triples of neighbours, one separator per triple, quote-wrapped on every fourth
	used = 0
	for i := 0; i+2 < n && used < quota[3]; i++ {
		sep := tokenSeparators[(i+2)%len(tokenSeparators)]
		s := toks[i] + sep + toks[i+1] + sep + toks[i+2]
		if i%4 == 3 {
			s = `"` + toks[i] + `"` + sep + `"` + toks[i+1] + `"` + sep + `"` + toks[i+2] + `"`
		}
		if add(s) {
			used++
		}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
