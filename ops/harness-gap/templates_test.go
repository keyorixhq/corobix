package main

import (
	"go/types"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/packages"
)

const tsrc = `package p

import (
	"crypto/x509"
	"net/http"
	"time"
)

type Item interface{ Less(Item) bool }
type Int int

func (a Int) Less(b Item) bool { return a < b.(Int) }

type Lonely interface{ Nope() }
type KeyFn func(string) (any, error)
type LessFn[T any] func(a, b T) bool
type CmpFn func(a, b string) bool

func Ordered[T int | string]() LessFn[T] { return func(a, b T) bool { return a < b } }

type Tree[T any] struct{ less LessFn[T] }

func NewTree[T any](degree int, less LessFn[T]) *Tree[T] { return &Tree[T]{less: less} }
func (t *Tree[T]) Put(v T)                             { t.less = nil }

type Raw struct{ hidden int }
type Parser struct{ data []byte }

func (p *Parser) Reset(b []byte) { p.data = b }
func (p *Parser) Next() bool     { return len(p.data) > 0 }

type Err struct{ msg string }

func (e *Err) Key() string { return e.msg }

type Box struct{ n int }

func NewBox(n int) *Box        { return &Box{n} }
func (b *Box) Get(i Item) bool { return b.n > 0 }

func WithKeyFn(k KeyFn)                   {}
func WithRecorder(f func(int) bool)       {}
func WithLess(f LessFn[int])              {}
func WithCmp(f CmpFn)                     {}
func WithAny(v any)                       {}
func WithItem(i Item)                     {}
func WithLonely(l Lonely)                 {}
func WithCert(c *x509.Certificate)        {}
func WithTime(t time.Time, d time.Duration) {}
func WithRequest(r *http.Request)         {}
func WithRaw(r Raw)                       {}
func WithJSON(m map[string]any)           {}
func Opts(opts ...func(*Box))             {}
`

func TestTemplateVerdicts(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module p\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "p.go"), []byte(tsrc), 0o644); err != nil {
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
	pkg := pkgs[0]
	e := newEnv(pkgs, true)
	noJSON := newEnv(pkgs, false)
	obj := func(name string) *types.Func {
		for id, o := range pkg.TypesInfo.Defs {
			if f, ok := o.(*types.Func); ok && id.Name == name {
				return f
			}
		}
		t.Fatalf("%s not found", name)
		return nil
	}
	cases := []struct {
		fn, verdict, tpl, code string
	}{
		{"WithKeyFn", "residue", "", fCbAny},
		{"WithRecorder", "template", tCallback, ""},
		{"WithLess", "template", tGeneric, ""}, // LessFn[int] is produced by Ordered[int]
		{"WithCmp", "residue", "", fComparator},
		{"WithAny", "residue", "", fAny},
		{"WithItem", "template", tIface, ""},
		{"WithLonely", "residue", "", fNoImpl},
		{"WithCert", "residue", "", fForeign},
		{"WithTime", "template", tTime, ""},
		{"WithRequest", "template", tStdlib, ""},
		{"WithRaw", "unclear", "", fZero},
		{"WithJSON", "template", tLiteral, ""},
		{"Opts", "template", tCallback, ""},
		{"NewTree", "template", tGeneric, ""},
		{"Put", "template", tGeneric, ""},
		{"Reset", "template", tChain, ""},
		{"Next", "template", tChain, ""},
		{"Get", "template", tIface, ""},
		{"Key", "unclear", "", fZero},
	}
	for _, c := range cases {
		v := e.judge(obj(c.fn))
		if v.v != c.verdict || v.tpl != c.tpl || (c.verdict != "template" && v.code != c.code) {
			t.Errorf("%s: got %s/%s/%s (%s), want %s/%s/%s", c.fn, v.v, v.tpl, v.code, v.why, c.verdict, c.tpl, c.code)
		}
	}
	if v := noJSON.judge(obj("WithJSON")); v.v != "residue" || v.code != fAny {
		t.Errorf("WithJSON without the json filler: got %s/%s, want residue/%s", v.v, v.code, fAny)
	}
}
