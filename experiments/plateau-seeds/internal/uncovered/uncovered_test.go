package uncovered

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/profile"
)

const synthDir = "../../testdata/synth"

func run(t *testing.T, o Options) *Report {
	t.Helper()
	f, err := os.Open(synthDir + "/synth.cover")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	bl, err := profile.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	res, err := MapResolver([]string{"example.com/synth=" + synthDir})
	if err != nil {
		t.Fatal(err)
	}
	o.Resolve = res
	rep, err := Analyze(bl, o)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func find(t *testing.T, r *Report, line int) Block {
	t.Helper()
	for _, b := range r.Blocks {
		if b.Start.Line == line {
			return b
		}
	}
	t.Fatalf("no uncovered block starting at line %d", line)
	return Block{}
}

func conds(b Block) string {
	var p []string
	for _, g := range b.Guards {
		p = append(p, g.Kind+":"+g.Cond)
	}
	return strings.Join(p, " | ")
}

func TestTotals(t *testing.T) {
	r := run(t, Options{Target: "synth"})
	if r.Schema != Schema || r.Target != "synth" {
		t.Fatalf("bad header %+v", r)
	}
	// 21 blocks in the fixture, 8 uncovered (see synth.cover).
	if r.Totals.Blocks != 21 || r.Totals.Uncovered != 8 || len(r.Blocks) != 8 {
		t.Fatalf("totals %+v, %d blocks", r.Totals, len(r.Blocks))
	}
	if r.Blocks[0].Rank != 0 || r.Ranked {
		t.Fatal("unranked report must not carry ranks")
	}
}

func TestGuards(t *testing.T) {
	r := run(t, Options{})
	want := map[int]string{
		21: "after-exit-if:!(len(data) < 2) | after-exit-if:!(data[0] != 0x7f) | default:default | if:len(data) > 8 && data[2] == 0xff",
		26: "after-exit-if:!(len(data) < 2) | after-exit-if:!(data[0] != 0x7f) | for:i < len(data) && data[i] != 0 | if:data[i] == 0x80",
		38: "after-exit-if:!(sum != 0x2a)",
		40: "after-exit-if:!(sum != 0x2a) | for:j < n",
		48: "if:x > 0",
	}
	for line, w := range want {
		if got := conds(find(t, r, line)); got != w {
			t.Errorf("line %d guards:\n got  %s\n want %s", line, got, w)
		}
	}
	if sw := find(t, r, 21).Guards[2].Switch; sw != "data[1]" {
		t.Errorf("default guard switch tag = %q", sw)
	}
	if g := find(t, r, 21).Guards[3]; g.Line != 20 {
		t.Errorf("if guard position = %d:%d, want line 20", g.Line, g.Col)
	}
	if f := find(t, r, 40).Func; f != "Checked" {
		t.Errorf("func = %q", f)
	}
}

func TestFrontierAndDistance(t *testing.T) {
	r := run(t, Options{})
	for line, want := range map[int]bool{21: true, 26: true, 38: true, 42: true, 40: false, 48: false} {
		if got := find(t, r, line).Frontier; got != want {
			t.Errorf("line %d frontier=%v want %v", line, got, want)
		}
	}
	if d := find(t, r, 21).Distance; d != 1 {
		t.Errorf("line 21 distance=%d want 1", d)
	}
	if d := find(t, r, 47).Distance; d != -1 {
		t.Errorf("Unused has no covered block: distance=%d want -1", d)
	}
}

func TestRankOrderAndTop(t *testing.T) {
	r := run(t, Options{Rank: true})
	var got []int
	for _, b := range r.Blocks {
		got = append(got, b.Start.Line)
	}
	want := []int{38, 21, 26, 42, 40, 47, 48, 50}
	if len(got) != len(want) {
		t.Fatalf("order %v", got)
	}
	for i := range want {
		if got[i] != want[i] || r.Blocks[i].Rank != i+1 {
			t.Fatalf("order %v want %v", got, want)
		}
	}
	top := run(t, Options{Rank: true, Top: 3})
	if len(top.Blocks) != 3 || top.Totals.Uncovered != 8 {
		t.Fatalf("top: %d blocks, totals %+v", len(top.Blocks), top.Totals)
	}
}

func TestIncludeExcludeAndErrors(t *testing.T) {
	r := run(t, Options{Include: regexp.MustCompile(`nomatch`)})
	if r.Totals.Blocks != 0 || len(r.Blocks) != 0 || r.Blocks == nil {
		t.Fatalf("include filter: %+v", r)
	}
	r = run(t, Options{Exclude: regexp.MustCompile(`synth\.go$`)})
	if r.Totals.Blocks != 0 {
		t.Fatalf("exclude filter: %+v", r.Totals)
	}
	bl := []profile.Block{{File: "other.org/x/y.go", StartLine: 1, StartCol: 1, EndLine: 1, EndCol: 2, NumStmt: 1}}
	res, _ := MapResolver([]string{"example.com/synth=" + synthDir})
	if _, err := Analyze(bl, Options{Resolve: res}); err == nil || !strings.Contains(err.Error(), "no --map") {
		t.Fatalf("unmapped file must fail closed, got %v", err)
	}
	if _, err := MapResolver([]string{"nodir"}); err == nil {
		t.Fatal("malformed --map must fail")
	}
}

func TestDeterministic(t *testing.T) {
	a, b := run(t, Options{Rank: true}), run(t, Options{Rank: true})
	for i := range a.Blocks {
		if conds(a.Blocks[i]) != conds(b.Blocks[i]) || a.Blocks[i].Start != b.Blocks[i].Start {
			t.Fatal("non-deterministic output")
		}
	}
}
