package harness

import (
	"bytes"
	"encoding/base64"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/target"
)

func render(t *testing.T, tg target.Target) string {
	t.Helper()
	tg.FuzzFunc = FuzzName(tg)
	src, err := Render(tg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "x_test.go", src, 0); err != nil {
		t.Fatalf("generated source does not parse: %v\n%s", err, src)
	}
	return src
}

func TestRenderBytesAndReaderPayloadComesLast(t *testing.T) {
	src := render(t, target.Target{ID: "p.Read", PkgPath: "m/p", Name: "Read", Returns: 2, Params: []target.Param{
		{Name: "r", Kind: "reader", Type: "io.Reader", Payload: true},
		{Name: "limit", Kind: "int", Type: "int"},
	}})
	if i, j := strings.Index(src, "a1 := r.Int()"), strings.Index(src, "a0 := bytes.NewReader(r.Rest())"); i < 0 || j < 0 || i > j {
		t.Fatalf("scalar arguments must be read before the payload takes the rest:\n%s", src)
	}
	if !strings.Contains(src, "_, _ = target.Read(a0, a1)") {
		t.Fatalf("call missing:\n%s", src)
	}
}

func TestRenderMethodWithConstructor(t *testing.T) {
	src := render(t, target.Target{ID: "p.D.Do", PkgPath: "m/p", Name: "Do", Recv: "D", Ctor: "NewD", CtorErr: true,
		Params: []target.Param{{Name: "s", Kind: "string", Type: "string", Payload: true}}})
	for _, want := range []string{"recv, err := target.NewD()", "recv.Do(a0)", "r.RestString()"} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in\n%s", want, src)
		}
	}
}

func TestRenderRoundTripUsesOracleHelper(t *testing.T) {
	src := render(t, target.Target{ID: "p.RT", PkgPath: "m/p", Name: "RoundTrip_Decode", Class: "roundtrip",
		Pair: &target.Pair{Enc: "Encode", Dec: "Decode", Shape: "typed", DataKind: "bytes"}})
	if !strings.Contains(src, "crbxfzRoundTripFail") || !strings.Contains(src, "crbxfzEqual(v1, v2)") {
		t.Fatalf("round trip oracle missing:\n%s", src)
	}
}

func TestRenderRefusesUnknownKind(t *testing.T) {
	_, err := Render(target.Target{ID: "x", Name: "F", Params: []target.Param{{Kind: "chan"}}})
	if err == nil {
		t.Fatal("expected an error for a parameter kind with no generator")
	}
}

func TestCollectSeedsPrefersPackageTestsThenGeneric(t *testing.T) {
	dir := t.TempDir()
	src := "package p\nimport \"testing\"\nfunc TestX(t *testing.T) { _ = \"key: [1, 2]\"; _ = \"plain\" }\n"
	if err := os.WriteFile(filepath.Join(dir, "p_test.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	seeds := CollectSeeds(dir, 48)
	if len(seeds) < 5 || string(seeds[0]) != "key: [1, 2]" {
		t.Fatalf("structured literal from the package's tests should lead: %q", seeds[:2])
	}
	seen := map[string]bool{}
	for _, s := range seeds {
		if seen[string(s)] {
			t.Fatalf("duplicate seed %q", s)
		}
		seen[string(s)] = true
	}
}

func TestSlugAndFuzzName(t *testing.T) {
	tg := target.Target{PkgDir: "/r/internal/x-y", Recv: "T", Name: "Do"}
	if got := Slug("/r", tg); got != "internal_x_y" {
		t.Errorf("slug = %q", got)
	}
	if got := Slug("/r", target.Target{PkgDir: "/r"}); got != "root" {
		t.Errorf("root slug = %q", got)
	}
	if got := FuzzName(tg); got != "FuzzCrbx_T_Do" {
		t.Errorf("fuzz name = %q", got)
	}
}

func TestRenderChainedNoParams(t *testing.T) {
	tg := target.Target{ID: "lib.Doc.Verify", PkgPath: "example.com/lib", PkgName: "lib", Name: "Verify", Recv: "Doc", RecvPtr: true,
		Returns: 1, Class: "bytes", FuzzFunc: "FuzzLibDocVerify", Producer: "Parse", ProducerKind: "bytes", ProducerPtr: true, ProducerErr: true}
	src, err := Render(tg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"recv, err := target.Parse(r.Rest())", "if recv == nil", "_ = recv.Verify()"} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in:\n%s", want, src)
		}
	}
}

func TestRenderChainedWithPayloadParam(t *testing.T) {
	tg := target.Target{ID: "lib.Doc.Unlock", PkgPath: "example.com/lib", PkgName: "lib", Name: "Unlock", Recv: "Doc", RecvPtr: true,
		Returns: 2, Class: "bytes", FuzzFunc: "FuzzLibDocUnlock", Producer: "Parse", ProducerKind: "bytes", ProducerPtr: true, ProducerErr: true,
		Params: []target.Param{{Name: "psk", Kind: "bytes", Type: "[]byte", Payload: true}}}
	src, err := Render(tg)
	if err != nil {
		t.Fatal(err)
	}
	prod := strings.Index(src, "target.Parse(r.Chunk())")
	pay := strings.Index(src, "a0 := r.Rest()")
	if prod < 0 || pay < 0 || prod > pay {
		t.Errorf("producer must take a length-prefixed chunk first and the method the rest:\n%s", src)
	}
}

func TestCollectSeedsDecodesPEMFixtures(t *testing.T) {
	dir := t.TempDir()
	der := []byte{0x30, 0x03, 0x02, 0x01, 0x07}
	body := base64.StdEncoding.EncodeToString(bytes.Repeat(der, 100))
	src := "package p\n\nvar fx = `-----BEGIN PKCS7-----\n" + body + "\n-----END PKCS7-----\n`\n"
	if err := os.WriteFile(filepath.Join(dir, "x_test.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, s := range CollectSeeds(dir, 16) {
		if bytes.Equal(s, bytes.Repeat(der, 100)) {
			found = true
		}
	}
	if !found {
		t.Fatal("the decoded PEM block is not among the seeds")
	}
}

func TestGenerateUsesDefaultSeedCount(t *testing.T) {
	root := t.TempDir()
	for n, src := range map[string]string{
		"go.mod":    "module example.com/m\n\ngo 1.22\n",
		"m.go":      "package m\n\nfunc Parse(b []byte) error { return nil }\n",
		"m_test.go": "package m\n\nvar fixture = \"structured-input-from-the-tests\"\n",
	} {
		if err := os.WriteFile(filepath.Join(root, n), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tg := target.Target{ID: "m.Parse", PkgPath: "example.com/m", PkgName: "m", PkgDir: root, Name: "Parse", Returns: 1, Class: "bytes",
		Params: []target.Param{{Name: "b", Kind: "bytes", Type: "[]byte", Payload: true}}}
	if err := Generate(root, []target.Target{tg}, Options{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(WorkDir(root), "harness", "root", "crbxfz_seeds_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "structured-input-from-the-tests") {
		t.Fatalf("a literal from the package's tests is not among the default seeds:\n%s", b)
	}
}

func TestSeedDirComesFirstAndIsDeduplicated(t *testing.T) {
	root, sd := t.TempDir(), t.TempDir()
	for n, src := range map[string]string{"go.mod": "module example.com/m\n\ngo 1.22\n", "m.go": "package m\n\nfunc Parse(b []byte) error { return nil }\n"} {
		if err := os.WriteFile(filepath.Join(root, n), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(sd, "a.bin"), []byte("my-own-seed"), 0o644)
	_ = os.WriteFile(filepath.Join(sd, "big.bin"), bytes.Repeat([]byte("x"), MaxSeedBytes+1), 0o644)
	tg := target.Target{ID: "m.Parse", PkgPath: "example.com/m", PkgName: "m", PkgDir: root, Name: "Parse", Returns: 1, Class: "bytes",
		Params: []target.Param{{Name: "b", Kind: "bytes", Type: "[]byte", Payload: true}}}
	if err := Generate(root, []target.Target{tg}, Options{SeedDir: sd}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(WorkDir(root), "harness", "root", "crbxfz_seeds_test.go"))
	s := string(b)
	i := strings.Index(s, "my-own-seed")
	if i < 0 || i > strings.Index(s, "\"null\"") {
		t.Fatalf("own seed missing or after the generic ones:\n%s", s)
	}
	if strings.Contains(s, strings.Repeat("x", 64)) {
		t.Fatal("a seed file over the size limit must be ignored")
	}
}
