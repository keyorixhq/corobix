package vdiff

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestChangedFuncs(t *testing.T) {
	rows, err := ChangedFuncs("testdata/focus/old", "testdata/focus/new")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Func] = r.Kind
	}
	want := map[string]string{"Edited": FuncChanged, "(*T).Method": FuncChanged, "Gone": FuncRemoved, "Fresh": FuncAdded}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("functions = %v, want %v (Same and CommentOnly must not be listed)", got, want)
	}
	for _, r := range rows {
		switch r.Kind {
		case FuncChanged:
			if r.Old == nil || r.New == nil {
				t.Errorf("%s: changed needs both ranges: %+v", r.Func, r)
			}
		case FuncRemoved:
			if r.Old == nil || r.New != nil {
				t.Errorf("%s: removed has an old range only: %+v", r.Func, r)
			}
		case FuncAdded:
			if r.Old != nil || r.New == nil {
				t.Errorf("%s: added has a new range only: %+v", r.Func, r)
			}
		}
	}
	for i := 1; i < len(rows); i++ {
		if rows[i-1].File+rows[i-1].Func > rows[i].File+rows[i].Func {
			t.Errorf("rows are not sorted: %s before %s", rows[i-1].Func, rows[i].Func)
		}
	}
	// Edited sits on lines 7-9 of the old file
	for _, r := range rows {
		if r.Func == "Edited" && (r.Old.Start != 7 || r.Old.End != 9) {
			t.Errorf("Edited old range = %+v, want 7-9", *r.Old)
		}
	}
}

const profile = `mode: set
example.com/m/lib.go:8.30,10.2 1 1
example.com/m/lib.go:14.20,14.30 1 0
example.com/m/other.go:8.30,10.2 1 1
`

func TestReached(t *testing.T) {
	blocks, err := ParseProfile(strings.NewReader(profile))
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 3 || blocks[0].Start != 8 || blocks[0].End != 10 || blocks[0].Count != 1 {
		t.Fatalf("blocks = %+v", blocks)
	}
	funcs := []FuncDiff{
		{Kind: FuncChanged, File: "lib.go", Func: "Edited", Old: &Pos{8, 10}},       // a counted block lies inside
		{Kind: FuncRemoved, File: "lib.go", Func: "Gone", Old: &Pos{14, 14}},        // the block has count 0
		{Kind: FuncChanged, File: "sub/lib.go", Func: "Edited", Old: &Pos{8, 10}},   // same lines, another file
		{Kind: FuncChanged, File: "lib.go", Func: "Far", Old: &Pos{30, 40}},         // no block there
		{Kind: FuncAdded, File: "lib.go", Func: "Fresh", New: &Pos{8, 10}},          // no old range: never reached
		{Kind: FuncChanged, File: "other.go", Func: "OtherEdited", Old: &Pos{9, 9}}, // block 8-10 straddles it
	}
	got := Reached(funcs, blocks, "example.com/m")
	want := []string{"lib.go Edited", "other.go OtherEdited"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reached = %v, want %v", got, want)
	}
	if _, err := ParseProfile(strings.NewReader("mode: set\nnot a block\n")); err == nil {
		t.Error("a malformed line is accepted")
	}
}

func TestApplyFocusOrdersAndAddsOnly(t *testing.T) {
	mk := func() Report {
		return Report{Normalised: true, Inputs: 4, Differences: []Difference{
			{Input: "a", Class: BehaviourChange},
			{Input: "b", Class: BehaviourChange},
			{Input: "c", Class: FixedInLatest},
			{Input: "d", Class: BehaviourChange},
		}}
	}
	funcs := []FuncDiff{
		{Kind: FuncChanged, File: "lib.go", Func: "F", Old: &Pos{1, 2}},
		{Kind: FuncChanged, File: "lib.go", Func: "G", Old: &Pos{3, 4}},
		{Kind: FuncAdded, File: "lib.go", Func: "H", New: &Pos{5, 6}},
	}
	reach := map[string][]string{"c": {"lib.go F"}, "d": {"lib.go F", "lib.go G"}}
	plain := mk()
	rep := mk()
	ApplyFocus(&rep, funcs, reach, []string{"a"})
	var order []string
	for _, d := range rep.Differences {
		order = append(order, d.Input)
	}
	if !reflect.DeepEqual(order, []string{"d", "c", "a", "b"}) {
		t.Errorf("order = %v, want [d c a b] (most changed functions reached first, then by name)", order)
	}
	if len(rep.Differences) != len(plain.Differences) || rep.Inputs != plain.Inputs {
		t.Error("focus changed the set of differences")
	}
	fo := rep.Focus
	if fo == nil || fo.Changed != 2 || fo.Reached != 2 || fo.Unmeasured != 1 || len(fo.Funcs) != 3 {
		t.Fatalf("focus = %+v", fo)
	}
	for _, f := range fo.Funcs {
		switch f.Func {
		case "F":
			if *f.ReachedBy != 2 {
				t.Errorf("F reached by %d, want 2", *f.ReachedBy)
			}
		case "H":
			if f.ReachedBy != nil {
				t.Error("an added function has no reach")
			}
		}
	}
	// without focus, nothing of this is in the text or the JSON
	var plainText, focusText strings.Builder
	WriteText(&plainText, "t", "p", "o", plain)
	WriteText(&focusText, "t", "p", "o", rep)
	if strings.Contains(plainText.String(), "focus") || strings.Contains(plainText.String(), "reaches") {
		t.Errorf("the plain report mentions focus:\n%s", plainText.String())
	}
	if !strings.Contains(focusText.String(), "reaches 2 changed function(s)") || !strings.Contains(focusText.String(), Lead) {
		t.Errorf("focus text:\n%s", focusText.String())
	}
}

// fixture module with a stand-in replay test: it reads the input directory and
// calls a different library function by the first byte of each file.
const coverLib1 = `package cf

func Edited(b []byte) int {
	return len(b) + 1
}

func Same(b []byte) int { return len(b) }

func Other(b []byte) int { return len(b) - 1 }
`

const coverLib2 = `package cf

func Edited(b []byte) int {
	return len(b) + 2
}

func Same(b []byte) int { return len(b) }

func Other(b []byte) int { return len(b) - 1 }
`

const coverTest = `package cf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplayStandIn(t *testing.T) {
	es, _ := os.ReadDir(os.Getenv("CRBXFZ_INPUT"))
	for _, e := range es {
		b, _ := os.ReadFile(filepath.Join(os.Getenv("CRBXFZ_INPUT"), e.Name()))
		if len(b) == 0 {
			continue
		}
		switch b[0] {
		case 'E':
			Edited(b)
		case 'S':
			Same(b)
		case 'X':
			panic("no profile is written when the process dies")
		}
	}
}
`

func writeCoverModule(t *testing.T, lib string) string {
	t.Helper()
	dir := t.TempDir()
	for n, c := range map[string]string{"go.mod": "module example.com/cf\n\ngo 1.21\n", "lib.go": lib, "replay_test.go": coverTest} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRunCoverMapsInputsToChangedFunctions(t *testing.T) {
	old, nw := writeCoverModule(t, coverLib1), writeCoverModule(t, coverLib2)
	funcs, err := ChangedFuncs(old, nw)
	if err != nil {
		t.Fatal(err)
	}
	if len(funcs) != 1 || funcs[0].Func != "Edited" {
		t.Fatalf("funcs = %+v, want only Edited", funcs)
	}
	in := t.TempDir()
	for n, c := range map[string]string{"e-in": "EAAA", "s-in": "SAAA", "z-in": "ZAAA", "x-in": "XAAA"} {
		if err := os.WriteFile(filepath.Join(in, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	env := append(os.Environ(), "GOPROXY=off", "GOFLAGS=")
	reach, unmeasured, err := RunCover(old, ".", "TestReplayStandIn", "example.com/cf", in, []string{"e-in", "s-in", "x-in", "z-in"}, env, funcs)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"e-in": {"lib.go Edited"}}
	if !reflect.DeepEqual(reach, want) {
		t.Errorf("reach = %v, want %v (s-in and z-in reach only unchanged code)", reach, want)
	}
	if !reflect.DeepEqual(unmeasured, []string{"x-in"}) {
		t.Errorf("unmeasured = %v, want [x-in]: a process that panics leaves no profile", unmeasured)
	}
}

// The sample for the coverage runs: the inputs that differ come first (they are
// the ones whose reach orders the report), then the rest by name, cut at max.
func TestPickSamples(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e"}
	diffs := []Difference{{Input: "d"}, {Input: "b"}}
	got, cut := PickSamples(names, diffs, 3)
	if strings.Join(got, ",") != "b,d,a" || cut != 2 {
		t.Errorf("max 3: got %v, cut %d; want b,d,a and 2 cut", got, cut)
	}
	got, cut = PickSamples(names, diffs, 1)
	if strings.Join(got, ",") != "b" || cut != 4 {
		t.Errorf("max 1: got %v, cut %d", got, cut)
	}
	for _, max := range []int{0, 5, 99} {
		got, cut = PickSamples(names, diffs, max)
		if len(got) != 5 || cut != 0 {
			t.Errorf("max %d must not cut: got %v, cut %d", max, got, cut)
		}
	}
}

func TestNoteCapAddsOnlyTheCutFields(t *testing.T) {
	rep := Report{Focus: &Focus{Funcs: []FocusFunc{}}}
	NoteCap(&rep, 3, 0)
	if rep.Focus.Sampled != 3 || rep.Focus.Capped != 0 || rep.Focus.Note != "" {
		t.Errorf("no cut: %+v", rep.Focus)
	}
	NoteCap(&rep, 3, 2)
	if rep.Focus.Capped != 2 || !strings.Contains(rep.Focus.Note, "cap") {
		t.Errorf("cut must be reported with a note: %+v", rep.Focus)
	}
}
