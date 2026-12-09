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

func TestRenderSiblingComparesBothForms(t *testing.T) {
	src := render(t, target.Target{ID: "p.Sibling(Parse,ParseString)", PkgPath: "m/p", Name: "Sibling_ParseString", Class: "sibling",
		Pair: &target.Pair{Enc: "Parse", Dec: "ParseString", Shape: "sibling", DataKind: "bytes", DataKindB: "string", Results: 1, ErrLast: true}})
	for _, want := range []string{
		"a0, aerr := target.Parse(data)",
		"b0, berr := target.ParseString(string(data))",
		"(aerr == nil) != (berr == nil)",
		"crbxfzEqual(a0, b0)",
		"crbxfzSiblingFail(",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in\n%s", want, src)
		}
	}
	// An error-only pair has no value to compare, and a plain one has no error to test.
	src = render(t, target.Target{ID: "p.Sibling(Check,CheckString)", PkgPath: "m/p", Name: "Sibling_CheckString", Class: "sibling",
		Pair: &target.Pair{Enc: "Check", Dec: "CheckString", Shape: "sibling", DataKind: "bytes", DataKindB: "string", Results: 0, ErrLast: true}})
	if strings.Contains(src, "crbxfzEqual") || !strings.Contains(src, "aerr, berr") && !strings.Contains(src, "aerr := ") {
		t.Errorf("error-only pair rendered wrongly:\n%s", src)
	}
	src = render(t, target.Target{ID: "p.Sibling(CountBytes,CountString)", PkgPath: "m/p", Name: "Sibling_CountString", Class: "sibling",
		Pair: &target.Pair{Enc: "CountBytes", Dec: "CountString", Shape: "sibling", DataKind: "bytes", DataKindB: "string", Results: 1}})
	if strings.Contains(src, "aerr") || !strings.Contains(src, "crbxfzEqual(a0, b0)") {
		t.Errorf("plain pair rendered wrongly:\n%s", src)
	}
}

func TestSiblingHelperFileOnlyForSiblingTargets(t *testing.T) {
	plain := target.Target{ID: "p.F", Name: "F"}
	sib := target.Target{ID: "p.S", Pair: &target.Pair{Shape: "sibling"}}
	rt := target.Target{ID: "p.R", Pair: &target.Pair{Shape: "typed"}}
	if needsSiblingHelper([]target.Target{plain, rt}, []int{0, 1}) {
		t.Error("helper written for a directory without sibling targets")
	}
	if !needsSiblingHelper([]target.Target{plain, sib}, []int{0, 1}) {
		t.Error("helper missing for a directory with a sibling target")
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

func TestRenderStdlibParameterKinds(t *testing.T) {
	tg := target.Target{ID: "lib.Check", PkgPath: "example.com/lib", PkgName: "lib", Name: "Check", Returns: 1, Class: "mixed", FuzzFunc: "FuzzLibCheck",
		Params: []target.Param{
			{Name: "pool", Kind: "certpool", Type: "*crypto/x509.CertPool"},
			{Name: "c", Kind: "cert", Type: "*crypto/x509.Certificate"},
			{Name: "cs", Kind: "certs", Type: "[]*crypto/x509.Certificate"},
			{Name: "oid", Kind: "oid", Type: "encoding/asn1.ObjectIdentifier"},
			{Name: "alg", Kind: "stdint", Type: "crypto/x509.SignatureAlgorithm"},
			{Name: "data", Kind: "bytes", Type: "[]byte", Payload: true},
		}}
	src, err := Render(tg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"r.CertPool()", "r.Cert()", "r.Certs()", "r.OID()", "x509.SignatureAlgorithm(r.Int())", `"crypto/x509"`} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in:\n%s", want, src)
		}
	}
	if strings.Contains(src, `"encoding/asn1"`) {
		t.Errorf("asn1 must not be imported by the target file (the helper file does):\n%s", src)
	}
}

func TestRenderChainedProducerComesFirstWhenMethodHasParams(t *testing.T) {
	tg := target.Target{ID: "lib.Doc.Trust", PkgPath: "example.com/lib", PkgName: "lib", Name: "Trust", Recv: "Doc", RecvPtr: true,
		Returns: 1, Class: "mixed", FuzzFunc: "FuzzLibDocTrust", Producer: "Parse", ProducerKind: "bytes", ProducerPtr: true, ProducerErr: true,
		Params: []target.Param{{Name: "pool", Kind: "certpool", Type: "*crypto/x509.CertPool"}}}
	src, err := Render(tg)
	if err != nil {
		t.Fatal(err)
	}
	prod := strings.Index(src, "target.Parse(r.Chunk())")
	arg := strings.Index(src, "a0 := r.CertPool()")
	if prod < 0 || arg < 0 || prod > arg {
		t.Errorf("seed layout is [len16][DER][params]: the producer chunk must be read first:\n%s", src)
	}
}

func TestX509HelperFileOnlyWhenNeeded(t *testing.T) {
	root := t.TempDir()
	write := func(name, src string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/lib\n\ngo 1.22\n")
	write("lib.go", "package lib\n\nfunc Plain(b []byte) int { return len(b) }\n")
	plain := target.Target{ID: "lib.Plain", PkgPath: "example.com/lib", PkgName: "lib", PkgDir: root, Name: "Plain", Returns: 1, Class: "bytes",
		Params: []target.Param{{Name: "b", Kind: "bytes", Type: "[]byte", Payload: true}}}
	if err := Generate(root, []target.Target{plain}, Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(Dir(root, plain), "crbxfz_x509_test.go")); err == nil {
		t.Error("the x509 helper file must not be written for a target without certificate, pool or OID parameters")
	}
	withCert := plain
	withCert.ID, withCert.Name = "lib.Check", "Check"
	withCert.Params = []target.Param{{Name: "c", Kind: "cert", Type: "*crypto/x509.Certificate"}, {Name: "b", Kind: "bytes", Type: "[]byte", Payload: true}}
	if err := Generate(root, []target.Target{withCert}, Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(Dir(root, withCert), "crbxfz_x509_test.go")); err != nil {
		t.Errorf("the x509 helper file is missing for a target with a certificate parameter: %v", err)
	}
}

func TestCollectSeedsAddsLengthPrefixedFixtures(t *testing.T) {
	dir := t.TempDir()
	pemText := "-----BEGIN CERTIFICATE-----\n" + strings.Repeat("QUJDREVGR0hJSktMTU5PUFFS\n", 20) + "-----END CERTIFICATE-----\n"
	src := "package p\nimport \"testing\"\nfunc TestX(t *testing.T) { _ = `" + pemText + "` }\n"
	if err := os.WriteFile(filepath.Join(dir, "x_test.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	seeds := CollectSeeds(dir, 32)
	var raw, prefixed int
	for _, s := range seeds {
		if len(s) > 2 && int(s[0])<<8|int(s[1]) == len(s)-2 && strings.HasPrefix(string(s[2:]), "ABCDEFGH") {
			prefixed++
		}
		if strings.HasPrefix(string(s), "ABCDEFGH") {
			raw++
		}
	}
	if raw != 1 || prefixed != 1 {
		t.Errorf("want the decoded fixture once raw and once with a two-byte length, got raw=%d prefixed=%d (%d seeds)", raw, prefixed, len(seeds))
	}
}
