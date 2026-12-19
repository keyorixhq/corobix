package corpus

import (
	"strings"
	"testing"
)

const fixture = "../../testdata/harness/synth_fuzz.go.txt"

func TestParseHarness(t *testing.T) {
	h, err := ParseHarness(fixture, "FuzzDecode")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(h.Types, ","); got != "[]byte,string,int,byte" {
		t.Fatalf("types = %s", got)
	}
	if len(h.Seeds) != 2 || h.SkippedSeeds != 1 {
		t.Fatalf("seeds=%d skipped=%d", len(h.Seeds), h.SkippedSeeds)
	}
	want0 := "go test fuzz v1\n[]byte(\"\\x7f\\x01\")\nstring(\"name\")\nint(3)\nbyte('\\a')\n"
	if h.Seeds[0] != want0 {
		t.Fatalf("seed 0:\n%q\nwant\n%q", h.Seeds[0], want0)
	}
	if !strings.HasPrefix(h.Source, "func FuzzDecode(") {
		t.Fatalf("source starts %q", h.Source[:20])
	}
	// Every harness seed must itself pass the strict validator.
	for i, s := range h.Seeds {
		if _, err := Parse([]byte(s), h.Types, 0); err != nil {
			t.Errorf("seed %d rejected by Parse: %v", i, err)
		}
	}
	p, err := ParseHarness(fixture, "FuzzPair")
	if err != nil || strings.Join(p.Types, ",") != "int,int" {
		t.Fatalf("grouped params: %v %v", p, err)
	}
}

func TestParseHarnessErrors(t *testing.T) {
	if _, err := ParseHarness(fixture, "FuzzBad"); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("[]string must be unsupported, got %v", err)
	}
	if _, err := ParseHarness(fixture, "FuzzNope"); err == nil {
		t.Fatal("missing function must error")
	}
}

var types = []string{"[]byte", "string", "int", "byte"}

func good() string {
	return "go test fuzz v1\n[]byte(\"ab\\x00\")\nstring(\"x\")\nint(-5)\nbyte('a')\n"
}

func TestParseAccepts(t *testing.T) {
	r, err := Parse([]byte(good()), types, 16)
	if err != nil {
		t.Fatal(err)
	}
	if r.Bytes != 4 || len(r.Lines) != 4 || r.Lines[2] != "int(-5)" {
		t.Fatalf("%+v", r)
	}
	// Aliases and numeric forms normalise to the canonical encoding.
	r, err = Parse([]byte("go test fuzz v1\n[]uint8(\"q\")\nstring(\"\")\nint(0x10)\nuint8(97)\n"), types, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r.Lines[0] != `[]byte("q")` || r.Lines[2] != "int(16)" || r.Lines[3] != "byte('a')" {
		t.Fatalf("%v", r.Lines)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"no header":      "[]byte(\"a\")\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"wrong header":   "go test fuzz v2\n[]byte(\"a\")\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"no newline":     strings.TrimSuffix(good(), "\n"),
		"too few":        "go test fuzz v1\n[]byte(\"a\")\n",
		"too many":       good() + "int(1)\n",
		"blank line":     "go test fuzz v1\n[]byte(\"a\")\n\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"wrong type":     "go test fuzz v1\nstring(\"a\")\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"not literal":    "go test fuzz v1\n[]byte(os.Args[0])\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"call in arg":    "go test fuzz v1\n[]byte(string(\"a\"))\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"concat":         "go test fuzz v1\n[]byte(\"a\"+\"b\")\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"two args":       "go test fuzz v1\n[]byte(\"a\", \"b\")\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"int overflow":   "go test fuzz v1\n[]byte(\"a\")\nstring(\"x\")\nint(99999999999999999999)\nbyte(1)\n",
		"byte overflow":  "go test fuzz v1\n[]byte(\"a\")\nstring(\"x\")\nint(1)\nbyte(300)\n",
		"neg unsigned":   "go test fuzz v1\n[]byte(\"a\")\nstring(\"x\")\nint(1)\nbyte(-1)\n",
		"over arg cap":   "go test fuzz v1\n[]byte(\"" + strings.Repeat("a", 17) + "\")\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"garbage":        "go test fuzz v1\n}{\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"int as string":  "go test fuzz v1\n[]byte(\"a\")\nstring(7)\nint(1)\nbyte(1)\n",
		"CRLF":           strings.ReplaceAll(good(), "\n", "\r\n"),
		"bad escape":     "go test fuzz v1\n[]byte(\"\\q\")\nstring(\"x\")\nint(1)\nbyte(1)\n",
		"trailing stuff": "go test fuzz v1\n[]byte(\"a\") // x\nstring(\"x\")\nint(1)\nbyte(1)\n",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in), types, 16); err == nil {
			t.Errorf("%s: accepted, want rejection", name)
		}
	}
}

func TestOtherTypes(t *testing.T) {
	ts := []string{"bool", "float64", "uint16", "rune", "int8"}
	in := "go test fuzz v1\nbool(true)\nfloat64(-1.5e3)\nuint16(65535)\nrune('x')\nint8(-128)\n"
	r, err := Parse([]byte(in), ts, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r.Lines[1] != "float64(-1500)" || r.Lines[3] != "rune('x')" {
		t.Fatalf("%v", r.Lines)
	}
	for _, bad := range []string{"bool(1)", "float64(\"1\")", "uint16(65536)", "int8(128)"} {
		row := map[string]string{"bool(1)": "bool(1)\nfloat64(1)\nuint16(1)\nrune(1)\nint8(1)",
			"float64(\"1\")": "bool(true)\nfloat64(\"1\")\nuint16(1)\nrune(1)\nint8(1)",
			"uint16(65536)":  "bool(true)\nfloat64(1)\nuint16(65536)\nrune(1)\nint8(1)",
			"int8(128)":      "bool(true)\nfloat64(1)\nuint16(1)\nrune(1)\nint8(128)"}[bad]
		if _, err := Parse([]byte("go test fuzz v1\n"+row+"\n"), ts, 0); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
