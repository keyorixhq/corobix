package vdiffplan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/fuzzconf"
)

// All names are invented.
var discFixture = []Discovered{
	{ID: "parse.Parse", PkgPath: "example.com/lib/alpha/parse", Name: "Parse"},
	{ID: "parse.Decoder.Decode", PkgPath: "example.com/lib/alpha/parse", Name: "Decode", Recv: "Decoder"},
	{ID: "parse.Reader.Decode", PkgPath: "example.com/lib/alpha/parse", Name: "Decode", Recv: "Reader"},
	{ID: "sub.Load", PkgPath: "example.com/lib/alpha/sub/deep", Name: "Load"},
	{ID: "other.Parse", PkgPath: "example.com/lib/alpha/other", Name: "Parse"},
}

func TestRunIDMapsFuzzFunctionToDiscoverID(t *testing.T) {
	cases := []struct {
		name    string
		t       fuzzconf.Target
		ids     map[string]string
		want    string
		wantWhy string // fragment of the reason when want is ""
	}{
		{"function of the package", fuzzconf.Target{ID: "x", Pkg: "example.com/lib/alpha/parse", FuzzFunc: "FuzzParse"}, nil, "parse.Parse", ""},
		{"same name in another package is not taken", fuzzconf.Target{ID: "x", Pkg: "example.com/lib/alpha/other", FuzzFunc: "FuzzParse"}, nil, "other.Parse", ""},
		{"unique method", fuzzconf.Target{ID: "x", Pkg: "example.com/lib/alpha/sub/deep", FuzzFunc: "FuzzLoad"}, nil, "sub.Load", ""},
		{"two methods of one name are ambiguous", fuzzconf.Target{ID: "x", Pkg: "example.com/lib/alpha/parse", FuzzFunc: "FuzzDecode"}, nil, "", "ambiguous"},
		{"no such function", fuzzconf.Target{ID: "x", Pkg: "example.com/lib/alpha/parse", FuzzFunc: "FuzzNothing"}, nil, "", "no discover target"},
		{"explicit row wins", fuzzconf.Target{ID: "x", Pkg: "example.com/lib/alpha/parse", FuzzFunc: "FuzzDecode"}, map[string]string{"x": "parse.Reader.Decode"}, "parse.Reader.Decode", ""},
		{"explicit row naming an unknown id", fuzzconf.Target{ID: "x", Pkg: "example.com/lib/alpha/parse", FuzzFunc: "FuzzParse"}, map[string]string{"x": "parse.Gone"}, "", "not listed by discover"},
	}
	for _, c := range cases {
		got, why := RunID(c.t, discFixture, c.ids)
		if got != c.want || (c.want == "" && !strings.Contains(why, c.wantWhy)) {
			t.Errorf("%s: RunID = %q (%q), want %q %q", c.name, got, why, c.want, c.wantWhy)
		}
	}
}

func mkTree(t *testing.T, cache, module, version string) {
	t.Helper()
	esc := strings.NewReplacer("L", "!l", "B", "!b").Replace(module)
	if err := os.MkdirAll(filepath.Join(cache, esc+"@"+version), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestCacheNewestSkipsPrereleasesAndEscapes(t *testing.T) {
	cache := t.TempDir()
	for _, v := range []string{"v1.1.0", "v1.2.0", "v1.10.0", "v1.9.0", "v2.0.0-rc.1"} {
		mkTree(t, cache, "example.com/lib/alpha", v)
	}
	mkTree(t, cache, "example.com/Lib/Beta", "v0.3.0")
	if got := CacheNewest(cache, "example.com/lib/alpha"); got != "v1.10.0" {
		t.Errorf("newest = %q, want v1.10.0 (numeric order, no pre-release)", got)
	}
	if got := CacheNewest(cache, "example.com/Lib/Beta"); got != "v0.3.0" {
		t.Errorf("capitals are escaped in the cache: got %q", got)
	}
	if got := CacheNewest(cache, "example.com/lib/none"); got != "" {
		t.Errorf("no version cached: got %q", got)
	}
}

func fakeScan(trees *[]string) ScanFunc {
	return func(tree string) ([]Discovered, error) {
		*trees = append(*trees, filepath.Base(tree))
		return discFixture, nil
	}
}

func TestPlanResolvesRunIDsAndSkipsWhatCannotRun(t *testing.T) {
	mod, conf, newer, inputs := setup(t)
	cache := t.TempDir()
	mkTree(t, cache, "example.com/lib/alpha", "v1.2.0") // the pinned tree of the parse target
	// no pinned tree of alpha/sub: that row cannot run
	var scanned []string
	old := ScanTree
	ScanTree = fakeScan(&scanned)
	defer func() { ScanTree = old }()

	code, out, errs := runMain(t, "--conf", conf, "--module", mod, "--newer-list", newer, "--inputs", inputs, "--trees", cache, "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var p Plan
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatal(err)
	}
	if !p.Resolved {
		t.Error("plan does not say it is resolved")
	}
	var parse *Row
	for i, r := range p.Rows {
		if r.Target == "example.com-lib-alpha-parse__FuzzParse" {
			parse = &p.Rows[i]
		}
		if r.RunID == "" {
			t.Errorf("row %s has no run id: it is not runnable and should be skipped", r.Target)
		}
	}
	if parse == nil || parse.RunID != "parse.Parse" {
		t.Fatalf("parse row = %+v", parse)
	}
	reasons := map[string]string{}
	for _, s := range p.Skipped {
		reasons[s.Target] = s.Reason
	}
	if !strings.Contains(reasons["example.com-lib-alpha-sub-deep__FuzzDeep"], "pinned tree") {
		t.Errorf("a row without a pinned tree is skipped with that reason, got %q", reasons["example.com-lib-alpha-sub-deep__FuzzDeep"])
	}
	if len(scanned) != 1 {
		t.Errorf("scanned %v: only existing pinned trees are scanned, once each", scanned)
	}
}

func TestPlanTSVHasRunIDColumnOnlyWhenResolved(t *testing.T) {
	mod, conf, newer, _ := setup(t)
	_, plain, _ := runMain(t, "--conf", conf, "--module", mod, "--newer-list", newer)
	if strings.Contains(plain, "run_id") {
		t.Error("an unresolved plan keeps its old columns")
	}
	cache := t.TempDir()
	mkTree(t, cache, "example.com/lib/alpha", "v1.2.0")
	var scanned []string
	old := ScanTree
	ScanTree = fakeScan(&scanned)
	defer func() { ScanTree = old }()
	_, res, _ := runMain(t, "--conf", conf, "--module", mod, "--newer-list", newer, "--trees", cache)
	if !strings.HasPrefix(res, "target\tlibrary\tpinned\tnewer\tkept_inputs\tinput_files\trun_id\n") {
		t.Errorf("header = %q", strings.SplitN(res, "\n", 2)[0])
	}
}

func TestPlanNewerFormUsesTheLocalCacheOnly(t *testing.T) {
	mod, conf, _, _ := setup(t)
	cache := t.TempDir()
	mkTree(t, cache, "example.com/lib/alpha", "v1.3.0")
	mkTree(t, cache, "example.com/lib/alpha", "v1.2.0")
	mkTree(t, cache, "example.com/lib/gamma", "v2.3.4") // not behind
	var scanned []string
	old := ScanTree
	ScanTree = fakeScan(&scanned)
	defer func() { ScanTree = old }()
	code, out, errs := runMain(t, "--conf", conf, "--module", mod, "--newer", "--trees", cache, "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var p Plan
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Rows) != 1 || p.Rows[0].Library != "example.com/lib/alpha" || p.Rows[0].Newer != "v1.3.0" {
		t.Fatalf("rows = %+v", p.Rows)
	}
	for _, args := range [][]string{
		{"--conf", conf, "--module", mod, "--newer", "--newer-list", "x"},
		{"--conf", conf, "--module", mod, "--newer", "--live"},
	} {
		if code, _, _ := runMain(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2 (one source of newer versions)", args, code)
		}
	}
}
