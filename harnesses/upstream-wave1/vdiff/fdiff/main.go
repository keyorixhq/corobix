// fdiff lists the functions that differ between two source trees of one Go
// module (two versions), by comparing the gofmt-normalised text of every
// top-level func and method (comments ignored). Output: one JSON object per
// line, positions in the OLD tree (what a coverage profile of the pinned
// build refers to) and in the NEW tree.
//
//	fdiff OLD_DIR NEW_DIR
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type pos struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type row struct {
	Kind string `json:"kind"` // changed | added | removed
	Dir  string `json:"dir"`  // package directory relative to the module root
	File string `json:"file"` // file relative to the module root (old for changed/removed, new for added)
	Func string `json:"func"` // Name or (Recv).Name
	Old  *pos   `json:"old,omitempty"`
	New  *pos   `json:"new,omitempty"`
}

type fn struct {
	file       string
	text       string
	start, end int
}

func collect(root string) (map[string]fn, error) {
	out := map[string]fn{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			n := d.Name()
			if n == "testdata" || n == "vendor" || n == ".git" || strings.HasPrefix(n, "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil // unparsable file: ignore, reported as unchanged
		}
		rel, _ := filepath.Rel(root, p)
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				var rb bytes.Buffer
				_ = format.Node(&rb, token.NewFileSet(), fd.Recv.List[0].Type)
				name = "(" + rb.String() + ")." + name
			}
			var b bytes.Buffer
			clean := *fd
			clean.Doc = nil
			if err := format.Node(&b, token.NewFileSet(), &clean); err != nil {
				continue
			}
			key := filepath.Dir(rel) + "\x00" + name
			out[key] = fn{file: rel, text: b.String(),
				start: fset.Position(fd.Pos()).Line, end: fset.Position(fd.End()).Line}
		}
		return nil
	})
	return out, err
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: fdiff OLD_DIR NEW_DIR")
		os.Exit(2)
	}
	oldF, err := collect(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	newF, err := collect(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var rows []row
	for k, o := range oldF {
		parts := strings.SplitN(k, "\x00", 2)
		n, ok := newF[k]
		switch {
		case !ok:
			rows = append(rows, row{"removed", parts[0], o.file, parts[1], &pos{o.start, o.end}, nil})
		case n.text != o.text:
			rows = append(rows, row{"changed", parts[0], o.file, parts[1], &pos{o.start, o.end}, &pos{n.start, n.end}})
		}
	}
	for k, n := range newF {
		if _, ok := oldF[k]; !ok {
			parts := strings.SplitN(k, "\x00", 2)
			rows = append(rows, row{"added", parts[0], n.file, parts[1], nil, &pos{n.start, n.end}})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].File != rows[j].File {
			return rows[i].File < rows[j].File
		}
		return rows[i].Func < rows[j].Func
	})
	enc := json.NewEncoder(os.Stdout)
	for _, r := range rows {
		_ = enc.Encode(r)
	}
}
