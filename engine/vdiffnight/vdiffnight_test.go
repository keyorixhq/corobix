package vdiffnight

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/vdiffplan"
)

type fake struct {
	calls [][]string
	feed  string // stdout of vdiff-feed
	vdiff string // stdout of vdiff
	vcode int
}

func (f *fake) Run(argv []string) ([]byte, int, error) {
	f.calls = append(f.calls, argv)
	if argv[1] == "vdiff-feed" {
		return []byte(f.feed), 0, nil
	}
	return []byte(f.vdiff), f.vcode, nil
}

func tree(t *testing.T, base string, targets ...string) (trees, corpora string) {
	trees, corpora = filepath.Join(base, "trees"), filepath.Join(base, "corpora")
	for _, tg := range targets {
		for _, v := range []string{"pinned", "newer"} {
			os.MkdirAll(filepath.Join(trees, tg, v), 0o755)
			os.MkdirAll(filepath.Join(corpora, tg, v), 0o755)
			os.WriteFile(filepath.Join(corpora, tg, v, "in-"+v), []byte("SECRET-BYTES"), 0o644)
		}
	}
	return
}

func planOf(ids ...string) vdiffplan.Plan {
	p := vdiffplan.Plan{Rows: []vdiffplan.Row{}}
	for _, id := range ids {
		p.Rows = append(p.Rows, vdiffplan.Row{Target: id, Library: "example.com/lib", Pinned: "v1.0.0", Newer: "v1.1.0", KeptInputs: "yes", InputFiles: 2})
	}
	return p
}

// The id vdiff is called with is the plan's run_id when the plan carries one,
// and an --ids row for the target wins over it.
func TestRunIDFromPlanAndIDsOverride(t *testing.T) {
	trees, corpora := tree(t, t.TempDir(), "a", "b")
	p := planOf("a", "b")
	p.Rows[0].RunID = "RunA"
	p.Rows[1].RunID = "RunB"
	s := Drive(p, Options{Trees: trees, Corpora: corpora, Out: "/o", Exe: "x", IDs: map[string]string{"b": "Mapped"}}, &fake{})
	if s.Rows[0].ID != "RunA" || s.Rows[1].ID != "Mapped" {
		t.Fatalf("ids %q %q", s.Rows[0].ID, s.Rows[1].ID)
	}
}

// A dry run lists the steps and never calls the runner.
func TestDryRunRunsNothing(t *testing.T) {
	trees, corpora := tree(t, t.TempDir(), "a", "b")
	f := &fake{}
	s := Drive(planOf("a", "b"), Options{Trees: trees, Corpora: corpora, Out: "/o", Exe: "crbx-fz"}, f)
	if len(f.calls) != 0 {
		t.Fatalf("a dry run called the runner %d time(s)", len(f.calls))
	}
	if s.Run || s.Statuses[Planned] != 2 || len(s.Rows[0].Steps) != 2 {
		t.Fatalf("summary %+v", s)
	}
	var b bytes.Buffer
	WriteText(&b, s)
	if !strings.Contains(b.String(), "vdiff-feed --target a") || strings.Contains(b.String(), "SECRET") {
		t.Errorf("text:\n%s", b.String())
	}
}

// --run sums the differences by class over the targets; a target nothing reaches is not replayed.
func TestRunSummarisesClasses(t *testing.T) {
	trees, corpora := tree(t, t.TempDir(), "a", "b")
	f := &fake{feed: `{"kept":[{"digest":"x"}]}`, vcode: 1,
		vdiff: `{"differences":[{"class":"behaviour-change"},{"class":"fixed-in-latest"},{"class":"behaviour-change"}]}`}
	s := Drive(planOf("a", "b"), Options{Trees: trees, Corpora: corpora, Out: "/o", Exe: "x", Run: true}, f)
	if s.Classes["behaviour-change"] != 4 || s.Classes["fixed-in-latest"] != 2 || s.Statuses[Differs] != 2 {
		t.Fatalf("%+v", s)
	}
	f2 := &fake{feed: `{"kept":[]}`}
	s = Drive(planOf("a"), Options{Trees: trees, Corpora: corpora, Out: "/o", Exe: "x", Run: true}, f2)
	if s.Rows[0].Status != NoReach || len(f2.calls) != 1 {
		t.Fatalf("status %s calls %d, want no-reach after the feed only", s.Rows[0].Status, len(f2.calls))
	}
	f3 := &fake{feed: `{"kept":[{}]}`, vcode: 2, vdiff: ``}
	s = Drive(planOf("a"), Options{Trees: trees, Corpora: corpora, Out: "/o", Exe: "x", Run: true}, f3)
	if s.Rows[0].Status != Failed {
		t.Fatalf("a vdiff build error (exit 2) must be failed, got %s", s.Rows[0].Status)
	}
}

func TestSkipsWithReasons(t *testing.T) {
	trees, corpora := tree(t, t.TempDir(), "a")
	p := planOf("a", "missing", "../esc")
	p.Rows = append(p.Rows, vdiffplan.Row{Target: "nokept", KeptInputs: "no"})
	s := Drive(p, Options{Trees: trees, Corpora: corpora, Exe: "x"}, &fake{})
	got := map[string]string{}
	for _, r := range s.Rows {
		got[r.Target] = r.Status + ":" + r.Reason
	}
	for tg, want := range map[string]string{"a": Planned, "missing": "tree missing", "../esc": "path element", "nokept": "no kept inputs"} {
		if !strings.Contains(got[tg], want) {
			t.Errorf("%s: %q, want %q", tg, got[tg], want)
		}
	}
}

func TestShardAndMax(t *testing.T) {
	trees, corpora := tree(t, t.TempDir(), "a", "b", "c", "d")
	o := Options{Trees: trees, Corpora: corpora, Exe: "x", ShardI: 1, N: 2}
	s := Drive(planOf("a", "b", "c", "d"), o, &fake{})
	if len(s.Rows) != 2 || s.Rows[0].Target != "b" || s.Rows[1].Target != "d" {
		t.Fatalf("shard 1/2: %+v", s.Rows)
	}
	o = Options{Trees: trees, Corpora: corpora, Exe: "x", Max: 3}
	if s := Drive(planOf("a", "b", "c", "d"), o, &fake{}); len(s.Rows) != 3 {
		t.Fatalf("max 3: %d rows", len(s.Rows))
	}
}

func writePlan(t *testing.T, dir string, p vdiffplan.Plan) string {
	b, _ := json.Marshal(p)
	path := filepath.Join(dir, "plan.json")
	os.WriteFile(path, b, 0o644)
	return path
}

// --run needs GATE=ALLOW; without --run nothing is gated and nothing runs.
func TestMainGate(t *testing.T) {
	base := t.TempDir()
	trees, corpora := tree(t, base, "a")
	plan := writePlan(t, base, planOf("a"))
	args := []string{"--plan", plan, "--trees", trees, "--corpora", corpora}
	f := &fake{feed: `{"kept":[]}`}
	var so, se bytes.Buffer
	if code := mainWith(append(args, "--run"), &so, &se, f, func(string) string { return "" }); code != 2 || len(f.calls) != 0 {
		t.Fatalf("--run without GATE: exit %d, %d call(s)", code, len(f.calls))
	}
	so.Reset()
	if code := mainWith(args, &so, &se, f, func(string) string { return "" }); code != 0 || len(f.calls) != 0 {
		t.Fatalf("dry run: exit %d, %d call(s)\n%s", code, len(f.calls), se.String())
	}
	if code := mainWith(append(args, "--run"), &so, &se, f, func(k string) string {
		if k == "GATE" {
			return "ALLOW"
		}
		return ""
	}); code != 0 || len(f.calls) != 1 {
		t.Fatalf("--run with GATE=ALLOW: exit %d, %d call(s)\n%s", code, len(f.calls), se.String())
	}
}
