package sast

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Mark is the source marker of a candidate: sast:<tool>:<rule>. The tool is
// lower-cased and both parts are reduced to [a-z0-9._-]; a candidate with this
// mark is a lead for a person, never a confirmed finding.
func Mark(tool, rule string) string {
	return "sast:" + markPart(strings.ToLower(tool)) + ":" + markPart(rule)
}

func markPart(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-', r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "_"
	}
	if b.Len() > 80 {
		return b.String()[:80]
	}
	return b.String()
}

// Dedupe collapses results of the same tool, rule, file and line range (a
// scanner run twice into one file, or one rule firing on one place through two
// query paths) and returns the number of results dropped. Order is kept.
func Dedupe(fs []Finding) ([]Finding, int) {
	type k struct {
		tool, rule, file string
		s, e             int
	}
	seen := map[k]bool{}
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		key := k{f.Tool, f.Rule, f.File, f.Start, f.End}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out, len(fs) - len(out)
}

const maxGoFileBytes = 4 << 20

// ResolveFuncs fills Func (and the function's line span) for findings whose
// tool named no function. It only parses the module's own .go files with
// go/parser (nothing is type-checked, built or run) and keeps names and line
// numbers, never text. A file that is not a regular file inside root, is too
// large or does not parse leaves its findings without a function.
func ResolveFuncs(fs []Finding, root string) []Finding {
	type span struct {
		name       string
		start, end int
	}
	cache := map[string][]span{}
	out := append([]Finding(nil), fs...)
	for i, f := range out {
		if f.Func != "" || root == "" || !strings.HasSuffix(f.File, ".go") {
			continue
		}
		sp, ok := cache[f.File]
		if !ok {
			sp = func() []span {
				p := filepath.Join(root, filepath.FromSlash(f.File))
				fi, err := os.Lstat(p)
				if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxGoFileBytes {
					return nil
				}
				fset := token.NewFileSet()
				af, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
				if err != nil {
					return nil
				}
				var r []span
				for _, d := range af.Decls {
					if fd, ok := d.(*ast.FuncDecl); ok {
						r = append(r, span{fd.Name.Name, fset.Position(fd.Pos()).Line, fset.Position(fd.End()).Line})
					}
				}
				return r
			}()
			cache[f.File] = sp
		}
		for _, s := range sp {
			if f.Start >= s.start && f.End <= s.end {
				out[i].Func = s.name
				break
			}
		}
	}
	return out
}

// Site is where a fuzz finding failed: the dedupe key against SAST candidates.
type Site struct {
	File       string
	Func       string // may be empty (then only lines decide)
	Start, End int
}

// Overlaps reports whether the candidate sits where the fuzz finding is: same
// file and, when both name a function, the same function; otherwise
// overlapping line ranges.
func (s Site) Overlaps(f Finding) bool {
	if s.File != f.File {
		return false
	}
	if s.Func != "" && f.Func != "" {
		return s.Func == f.Func
	}
	return f.Start <= s.End && s.Start <= f.End
}

// Feature is the export row of one candidate. It has no message, no snippet
// and no source text: only identifiers and line numbers.
type Feature struct {
	Mark      string `json:"mark"`
	Tool      string `json:"tool"`
	Rule      string `json:"rule"`
	Level     string `json:"level"`
	File      string `json:"file"`
	Func      string `json:"func"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	// DuplicateOfFuzz is true when a fuzz finding sits at the same place. The
	// candidate is kept and flagged, not dropped.
	DuplicateOfFuzz bool `json:"duplicate_of_fuzz"`
}

// Features turns findings into export rows, flagging those that match a site.
func Features(fs []Finding, sites []Site) []Feature {
	out := make([]Feature, 0, len(fs))
	for _, f := range fs {
		dup := false
		for _, s := range sites {
			if s.Overlaps(f) {
				dup = true
				break
			}
		}
		out = append(out, Feature{Mark: Mark(f.Tool, f.Rule), Tool: f.Tool, Rule: f.Rule, Level: f.Level,
			File: f.File, Func: f.Func, StartLine: f.Start, EndLine: f.End, DuplicateOfFuzz: dup})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		return a.Mark < b.Mark
	})
	return out
}

// TSV renders rows with a header. Every field is already restricted to
// identifiers, paths and numbers; a tab or newline in a path is replaced.
func TSV(fs []Feature) string {
	var b strings.Builder
	b.WriteString("mark\ttool\trule\tlevel\tfile\tfunc\tstart_line\tend_line\tduplicate_of_fuzz\n")
	clean := func(s string) string { return strings.NewReplacer("\t", "_", "\n", "_", "\r", "_").Replace(s) }
	for _, f := range fs {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%t\n", clean(f.Mark), clean(f.Tool), clean(f.Rule),
			f.Level, clean(f.File), clean(f.Func), f.StartLine, f.EndLine, f.DuplicateOfFuzz)
	}
	return b.String()
}
