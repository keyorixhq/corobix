package harness

import (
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
