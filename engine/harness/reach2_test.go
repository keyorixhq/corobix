package harness_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
)

// Parameter shapes that came from another package of the same module: a
// struct built by its constructor, an interface satisfied by a concrete type,
// a constructor argument of a named integer type filled from bits, a pointer the function itself
// replaces when nil, and an interface{} field of an options struct.
var reach2Files = map[string]string{
	"go.mod": "module example.com/lib\n\ngo 1.22\n",
	"node/node.go": `package node

type Node interface{ Kids() int }

type Block struct{ n int }

func (b *Block) Kids() int { return b.n }

// Leaf takes no children by contract; it must never be picked to satisfy Node.
type Leaf struct{ x int }

type Text struct{ Leaf }

func (t *Text) Kids() int { panic("leaf node cannot have children") }

type Flags int

type Config struct{ depth int }

func NewConfig(f Flags) *Config { return &Config{depth: int(f) & 3} }

type Renderer struct{ v int }
`,
	"lang/lang.go": `package lang

// Tag has no constructor with a number: it comes from ready-made values.
type Tag struct{ id int }

var (
	English = Tag{1}
	German  = Tag{2}
	Spanish = Tag{3}
)

// Matcher is only ever built by NewMatcher; its implementation is unexported.
type Matcher interface{ Match(want ...string) int }

type matcher struct{ have []Tag }

func (m *matcher) Match(want ...string) int { return len(m.have) + len(want) }

type Option func(*matcher)

func NewMatcher(t []Tag, opts ...Option) Matcher { return &matcher{have: t} }
`,
	"lib.go": `package lib

import "example.com/lib/lang"

// Pick takes a matcher of another package that only its constructor can make.
func Pick(m lang.Matcher, in ...string) int { return m.Match(in...) }
`,
	"lib2.go": `package lib

import (
	"io"

	"example.com/lib/node"
)

type Opts struct {
	Extra interface{}
}

// Walk takes a node of another package.
func Walk(n node.Node, data []byte) int {
	if len(data) > 0 {
		return n.Kids() + int(data[0])
	}
	return n.Kids()
}

// Build takes a configuration object made by a constructor of its package.
func Build(c *node.Config, data []byte) int { return len(data) }

// Render takes a renderer it replaces when nil.
func Render(data []byte, r *node.Renderer) int {
	if r == nil {
		r = &node.Renderer{}
	}
	return len(data)
}

// Dec is built from a number; its method takes the input.
type Decoder struct{ n int }

func (d *Decoder) Bytes(b []byte) ([]byte, error) { return b[:len(b)%(d.n+1)], nil }

type Enc interface{ NewDecoder() *Decoder }

type enc struct{ n int }

func (e enc) NewDecoder() *Decoder { return &Decoder{e.n} }

// Codec has scalar-only parameters: the input reaches code through the value it returns.
func Codec(n int) Enc { return enc{n} }

// Emit writes into a writer: it must get a buffer, never io.PipeWriter, which blocks for ever.
func Emit(w io.Writer, data []byte) { w.Write(data) }

// Each calls back for every byte; the callback returns an error.
func Each(data []byte, cb func(b byte, i int, k node.Flags) error) {
	for i, b := range data {
		_ = cb(b, i, 0)
	}
}

// Stream is a decoder built from a reader; its method takes only a pointer the
// decoder fills, so all of the input belongs to the reader (no length prefix, no cap).
type Stream struct{ r io.Reader }

func NewStream(r io.Reader) *Stream { return &Stream{r} }

func (s *Stream) Decode(v interface{}) error { _, err := io.ReadAll(s.r); return err }

// Run takes an options struct whose Extra field holds the input.
func Run(o Opts) int {
	if s, ok := o.Extra.(string); ok {
		return len(s)
	}
	return 0
}
`,
}

func TestReachForeignShapes(t *testing.T) {
	dir := t.TempDir()
	for n, s := range reach2Files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := discover.Scan(discover.Options{Root: dir, Max: 0})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string][]string{}
	for _, tg := range res.Targets {
		for _, p := range tg.Params {
			kinds[tg.Name] = append(kinds[tg.Name], p.Kind)
		}
	}
	want := map[string][]string{
		"Walk":   {"impl", "bytes"},
		"Build":  {"ctor", "bytes"},
		"Render": {"bytes", "nil"},
		"Pick":   {"factory", "strings"},
	}
	for name, ks := range want {
		got := kinds[name]
		if len(got) != len(ks) {
			t.Errorf("%s: parameter kinds %v, want %v", name, got, ks)
			continue
		}
		for i := range ks {
			if got[i] != ks[i] {
				t.Errorf("%s: parameter kinds %v, want %v", name, got, ks)
			}
		}
	}
	for _, tg := range res.Targets {
		if tg.Name == "Codec" && (tg.Chain == nil || tg.Chain.Final != "Bytes" || len(tg.Chain.Steps) != 1 || tg.Chain.Steps[0] != "NewDecoder") {
			t.Errorf("Codec: chain %+v, want NewDecoder().Bytes", tg.Chain)
		}
	}
	if got := kinds["Emit"]; len(got) != 2 || got[0] != "impl" {
		t.Errorf("Emit: parameter kinds %v, want [impl bytes]", got)
	}
	for _, tg := range res.Targets {
		if tg.Name == "Emit" && len(tg.Params[0].Impls) == 1 && tg.Params[0].Impls[0].Name != "Buffer" {
			t.Errorf("Emit: writer implementation %s, want bytes.Buffer", tg.Params[0].Impls[0].Name)
		}
	}
	for _, tg := range res.Targets {
		if tg.Name == "Pick" {
			f := tg.Params[0]
			if f.Ctor != "NewMatcher" || len(f.CtorArgs) != 1 || f.CtorArgs[0].Kind != "presets" || len(f.CtorArgs[0].Presets) != 3 {
				t.Errorf("Pick: factory %+v, want NewMatcher with three presets", f)
			}
		}
	}
	if got := kinds["Each"]; len(got) != 2 || got[1] != "func" {
		t.Errorf("Each: parameter kinds %v, want [bytes func]", got)
	}
	if _, ok := kinds["Codec"]; !ok {
		t.Error("Codec: a scalar-only builder should be a target")
	}
	if _, ok := kinds["Run"]; !ok {
		t.Error("Run: the interface{} field of its options struct should carry the input")
	}
	for _, tg := range res.Targets {
		if tg.Name != "Walk" {
			continue
		}
		for _, p := range tg.Params {
			for _, im := range p.Impls {
				if im.Name == "Text" {
					t.Error("Walk: a struct embedding Leaf must not be offered as an implementation")
				}
			}
		}
	}

	if err := harness.Generate(dir, res.Targets, harness.Options{}); err != nil {
		t.Fatal(err)
	}
	var streamSrc string
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && strings.HasSuffix(p, "FuzzCrbx_Stream_Decode_test.go") {
			b, _ := os.ReadFile(p)
			streamSrc = string(b)
		}
		return nil
	})
	if streamSrc == "" {
		t.Error("Stream.Decode: no generated harness")
	} else if strings.Contains(streamSrc, "Chunk") || !strings.Contains(streamSrc, "r.Rest()") {
		t.Errorf("Stream.Decode: the reader must get all of the input (r.Rest()), not a length-prefixed chunk:\n%s", streamSrc)
	}
	harness.Validate(dir, res.Targets, nil)
	for _, tg := range res.Targets {
		if tg.Status == harness.StatusRejected {
			t.Errorf("%s: harness rejected: %s", tg.ID, tg.StatusNote)
		}
	}
}
