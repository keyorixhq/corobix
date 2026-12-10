package main

import (
	"go/ast"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/packages"
)

const src = `package p

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"time"
)

type Item interface{ Less(Item) bool }
type Keyfunc func(int) (any, error)
type Opaque struct{ hidden int }
type Box[T any] struct{ v T }
type S struct{ n int }

func Generic[T any](v T)                {}
func WithFunc(s string, k Keyfunc)      {}
func WithCallback(f func(int) bool)     {}
func WithCtx(c context.Context)         {}
func WithTime(t time.Time)              {}
func WithIface(i Item)                  {}
func WithAny(v any)                     {}
func WithReader(r io.Reader)            {}
func WithWriter(w io.Writer)            {}
func WithCert(c *x509.Certificate)      {}
func WithRequest(r *http.Request)       {}
func WithOpaque(o Opaque)               {}
func WithBox(b Box[int])                {}
func Scalars(a, b int)                  {}
func (s *S) Len() int                   { return s.n }
func (s *S) Step() bool                 { s.n++; return true }
func (s *S) Do() error                  { return nil }
func MustThing(a, b int)                {}
`

func TestClassify(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module p\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "p.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedDeps | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo,
		Dir: dir, Env: append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=mod"),
	}
	pkgs, err := packages.Load(cfg, ".")
	if err != nil || len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		t.Fatalf("load: %v %v", err, pkgs)
	}
	pkg, f := pkgs[0], pkgs[0].Syntax[0]
	cases := []struct {
		name, reason, primary, sub string
	}{
		{"Generic", "generic function", cGeneric, ""},
		{"WithFunc", "", cFunc, ""},
		{"WithCallback", "", cFunc, ""},
		{"WithCtx", "", cCtxTime, ""},
		{"WithTime", "", cCtxTime, ""},
		{"WithIface", "", cIface, ""},
		{"WithAny", "", cIface, ""},
		{"WithReader", "", cIO, ""},
		{"WithWriter", "", cIO, ""},
		{"WithCert", "", cOpaque, ""},
		{"WithRequest", "", cOpaque, ""},
		{"WithOpaque", "", cOpaque, ""},
		{"WithBox", "", cGeneric, ""},
		{"Scalars", "no parameter that carries input (scalar-only or no parameters)", cOther, "scalar-only-or-no-input"},
		{"Len", "method with no input parameter: its input is the receiver's state", cOther, "accessor-no-input"},
		{"Step", "method with no input parameter: its input is the receiver's state", cSetup, ""},
		{"Do", "method with no input parameter: its input is the receiver's state", cSetup, ""},
		{"MustThing", "skipped", cOther, "must-wrapper"},
	}
	decls := map[string]*ast.FuncDecl{}
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok {
			decls[fd.Name.Name] = fd
		}
	}
	for _, c := range cases {
		fd := decls[c.name]
		if fd == nil {
			t.Fatalf("%s: not in the source", c.name)
		}
		primary, flags, sub := classify(fd, pkg, c.reason)
		if primary != c.primary || sub != c.sub {
			t.Errorf("%s: got primary %q (flags %q) sub %q, want %q sub %q", c.name, primary, flags, sub, c.primary, c.sub)
		}
	}
}

func TestScope(t *testing.T) {
	for p, want := range map[string]string{
		"github.com/x/y":                  "public",
		"github.com/x/y/internal/tracker": "internal",
		"github.com/x/y/internal/assert":  "internal",
		"github.com/x/y/test":             "test-support",
		"github.com/x/y/request":          "public",
	} {
		if got := scopeOf(p); got != want {
			t.Errorf("scopeOf(%q) = %q, want %q", p, got, want)
		}
	}
}
