package vdiffplan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// All names are invented: nothing here is a real library.
const goMod = `module example.com/app

go 1.21

require (
	example.com/lib/alpha v1.2.0 // indirect
	example.com/lib/beta v1.0.0
	example.com/lib/gamma v2.3.4
	example.com/lib/delta v0.9.0
	example.com/lib/alpha/sub v1.0.0
)

require example.com/lib/epsilon v1.0.0-rc.1

replace example.com/lib/delta => ../delta
`

const targetsConf = `# invented, deliberately not in id order
example.com/lib/epsilon|FuzzEps|30s
example.com/lib/alpha/parse|FuzzParse|30s
example.com/lib/alpha/sub/deep|FuzzDeep|30s
example.com/lib/beta|FuzzBeta|30s
example.com/lib/gamma/x|FuzzGamma|30s
example.com/lib/delta|FuzzDelta|30s
example.com/app/glue|FuzzGlue|30s
example.com/app/viaowner|FuzzVia|30s
`

// go list -m -u all style; the main module and an up-to-date module have no brackets.
const newerList = `example.com/app
example.com/lib/alpha v1.2.0 [v1.3.0]
example.com/lib/alpha/sub v1.0.0 [v1.0.1]
example.com/lib/beta v1.0.0
example.com/lib/gamma v2.3.4 [v2.3.3]
example.com/lib/delta v0.9.0 [v0.10.0]
example.com/lib/epsilon v1.0.0-rc.1 [v1.0.0]
example.com/lib/unused v1.0.0 [v1.1.0]
`

func setup(t *testing.T) (module, conf, newer, inputs string) {
	t.Helper()
	d := t.TempDir()
	w := func(name, body string) string {
		p := filepath.Join(d, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	w("mod/go.mod", goMod)
	conf = w("targets.conf", targetsConf)
	newer = w("newer.txt", newerList)
	inputs = filepath.Join(d, "inputs")
	// kept inputs for one target; an empty directory for another; none for the rest
	w("inputs/example.com-lib-alpha-parse__FuzzParse/a", "SECRETMARKER-one")
	w("inputs/example.com-lib-alpha-parse__FuzzParse/b", "SECRETMARKER-two")
	if err := os.MkdirAll(filepath.Join(inputs, "example.com-lib-epsilon__FuzzEps"), 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(d, "mod"), conf, newer, inputs
}

func runMain(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var so, se bytes.Buffer
	code := Main(args, &so, &se)
	return code, so.String(), se.String()
}

func TestPlanSelectsOnlyTargetsPinnedBehind(t *testing.T) {
	mod, conf, newer, inputs := setup(t)
	code, out, errs := runMain(t, "--conf", conf, "--module", mod, "--newer-list", newer, "--inputs", inputs, "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var p Plan
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatal(err)
	}
	got := map[string]Row{}
	var order []string
	for _, r := range p.Rows {
		got[r.Library] = r
		order = append(order, r.Target)
	}
	// alpha: the longest prefix of the pkg is alpha (not alpha/sub); sub/deep goes to alpha/sub;
	// epsilon: 1.0.0-rc.1 is behind 1.0.0
	for _, lib := range []string{"example.com/lib/alpha", "example.com/lib/alpha/sub", "example.com/lib/epsilon"} {
		if _, ok := got[lib]; !ok {
			t.Errorf("%s is pinned behind and is not in the plan: %+v", lib, p.Rows)
		}
	}
	if len(p.Rows) != 3 {
		t.Errorf("rows = %+v, want 3 (beta is current, gamma's 'newer' is older, delta is replaced, glue has no library)", p.Rows)
	}
	for i := 1; i < len(order); i++ {
		if order[i-1] > order[i] {
			t.Errorf("rows are not sorted by target id: %v", order)
		}
	}
	a := got["example.com/lib/alpha"]
	if a.Pinned != "v1.2.0" || a.Newer != "v1.3.0" || a.KeptInputs != KeptYes || a.InputFiles != 2 {
		t.Errorf("alpha row = %+v", a)
	}
	if e := got["example.com/lib/epsilon"]; e.KeptInputs != KeptNo || e.InputFiles != 0 {
		t.Errorf("an empty input directory is not kept inputs: %+v", e)
	}
	if s := got["example.com/lib/alpha/sub"]; s.KeptInputs != KeptNo {
		t.Errorf("sub row = %+v", s)
	}
	reasons := map[string]string{}
	for _, s := range p.Skipped {
		reasons[s.Target] = s.Reason
	}
	for id, frag := range map[string]string{
		"example.com-lib-delta__FuzzDelta":   "replaced",
		"example.com-lib-gamma-x__FuzzGamma": "not behind",
		"example.com-lib-beta__FuzzBeta":     "no newer",
		"example.com-app-glue__FuzzGlue":     "no library",
	} {
		if !strings.Contains(reasons[id], frag) {
			t.Errorf("skip %s = %q, want mention of %q", id, reasons[id], frag)
		}
	}
	if !strings.Contains(p.Lead, "not a finding") {
		t.Errorf("lead = %q", p.Lead)
	}
	if strings.Contains(out+errs, "SECRETMARKER") {
		t.Error("input bytes appear in the output")
	}
}

func TestPlanTSVIsDeterministicAndHasTheColumns(t *testing.T) {
	mod, conf, newer, inputs := setup(t)
	args := []string{"--conf", conf, "--module", mod, "--newer-list", newer, "--inputs", inputs}
	_, first, _ := runMain(t, args...)
	for i := 0; i < 3; i++ {
		if _, again, _ := runMain(t, args...); again != first {
			t.Fatalf("the output is not deterministic:\n%s\n%s", first, again)
		}
	}
	lines := strings.Split(strings.TrimRight(first, "\n"), "\n")
	if lines[0] != "target\tlibrary\tpinned\tnewer\tkept_inputs\tinput_files" || len(lines) != 4 {
		t.Fatalf("tsv:\n%s", first)
	}
	if want := "example.com-lib-alpha-parse__FuzzParse\texample.com/lib/alpha\tv1.2.0\tv1.3.0\tyes\t2"; lines[1] != want {
		t.Errorf("first row = %q, want %q", lines[1], want)
	}
	// without --inputs the state is unknown, not "no"
	_, noInputs, _ := runMain(t, "--conf", conf, "--module", mod, "--newer-list", newer)
	if !strings.Contains(noInputs, "\tunknown\t0") || strings.Contains(noInputs, "\tno\t") {
		t.Errorf("without --inputs:\n%s", noInputs)
	}
}

func TestPlanLibsFileMapsAPackageOutsideTheLibraryPath(t *testing.T) {
	mod, conf, newer, _ := setup(t)
	libs := filepath.Join(t.TempDir(), "libs.tsv")
	os.WriteFile(libs, []byte("# id\tlibrary\nexample.com-app-glue__FuzzGlue\texample.com/lib/beta\nexample.com-app-viaowner__FuzzVia\texample.com/lib/alpha\n"), 0o644)
	_, out, errs := runMain(t, "--conf", conf, "--module", mod, "--newer-list", newer, "--libs", libs)
	if strings.Contains(out, "FuzzGlue") {
		t.Errorf("glue maps to beta, which is current, and must not be listed:\n%s", out)
	}
	if !strings.Contains(out, "example.com-app-viaowner__FuzzVia\texample.com/lib/alpha\tv1.2.0\tv1.3.0") {
		t.Errorf("the --libs row is not used:\n%s\n%s", out, errs)
	}
}

func TestPlanUsageAndInputErrors(t *testing.T) {
	mod, conf, newer, _ := setup(t)
	cases := map[string][]string{
		"no source of newer versions": {"--conf", conf, "--module", mod},
		"both sources":                {"--conf", conf, "--module", mod, "--newer-list", newer, "--live"},
		"no conf":                     {"--module", mod, "--newer-list", newer},
		"no go.mod":                   {"--conf", conf, "--module", t.TempDir(), "--newer-list", newer},
		"missing list":                {"--conf", conf, "--module", mod, "--newer-list", newer + ".nope"},
	}
	for name, a := range cases {
		if code, out, _ := runMain(t, a...); code != 2 || out != "" {
			t.Errorf("%s: exit %d, stdout %q, want exit 2 and nothing on stdout", name, code, out)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v1.3.0", "v1.2.0", true},
		{"v1.2.0", "v1.3.0", false},
		{"v1.2.0", "v1.2.0", false},
		{"v1.10.0", "v1.9.0", true}, // numeric, not text
		{"v1.0.0", "v1.0.0-rc.1", true},
		{"v1.0.0-rc.1", "v1.0.0", false},
		{"v0.0.0-20240102000000-aaaaaaaaaaaa", "v0.0.0-20230102000000-bbbbbbbbbbbb", true},
		{"v2.0.0", "v1.99.99", true},
		{"garbage", "v1.0.0", false},
		{"v1.0.0", "", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParseNewerFormats(t *testing.T) {
	m, err := ParseNewer(strings.NewReader("example.com/a v1.0.0 [v1.1.0]\nexample.com/b v1.0.0 [v1.1.0] (deprecated)\nexample.com/c\tv1.0.0\tv1.2.0\nexample.com/d v1.0.0\n# x\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"example.com/a": "v1.1.0", "example.com/b": "v1.1.0", "example.com/c": "v1.2.0"}
	if len(m) != len(want) {
		t.Fatalf("got %v", m)
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %q, want %q", k, m[k], v)
		}
	}
}
