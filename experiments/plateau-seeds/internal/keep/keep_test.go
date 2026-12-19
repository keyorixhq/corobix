package keep

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/intake"
	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/profile"
)

var types = []string{"[]byte", "int"}

func file(payload string) string {
	return "go test fuzz v1\n[]byte(\"" + payload + "\")\nint(1)\n"
}

// fake replays "coverage" from a table keyed by payload; synthetic data only,
// nothing is executed. The f.Add seed always covers block 0.
type fake struct {
	cov    map[string][]int
	failOn string
	calls  int
}

func (f *fake) Replay(files []string) ([]profile.Block, error) {
	f.calls++
	hit := map[int]bool{0: true}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		for payload, blocks := range f.cov {
			if strings.Contains(string(b), `"`+payload+`"`) {
				if payload == f.failOn {
					return nil, ErrHarnessFailed
				}
				for _, k := range blocks {
					hit[k] = true
				}
			}
		}
	}
	var out []profile.Block
	for i := 0; i < 8; i++ {
		c := 0
		if hit[i] {
			c = 1
		}
		out = append(out, profile.Block{File: "lib/x.go", StartLine: i + 1, StartCol: 1, EndLine: i + 1, EndCol: 9, NumStmt: 2, Count: c})
	}
	out = append(out, profile.Block{File: "other/y.go", StartLine: 1, StartCol: 1, EndLine: 1, EndCol: 9, NumStmt: 1, Count: 1})
	return out, nil
}

func regexpLib() *regexp.Regexp { return regexp.MustCompile(`^lib/`) }

func setup(t *testing.T, cands map[string]string) (corpus, q, out string) {
	root := t.TempDir()
	corpus, in, q, out := filepath.Join(root, "corpus"), filepath.Join(root, "in"), filepath.Join(root, "q"), filepath.Join(root, "out")
	for _, d := range []string{corpus, in} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(corpus, "seed1"), []byte(file("base")), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, payload := range cands {
		if err := os.WriteFile(filepath.Join(in, name), []byte(file(payload)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m, err := intake.Run(intake.Options{Harness: "FuzzX", Types: types, InDir: in, Quarantine: q})
	if err != nil || len(m.Accepted) != len(cands) {
		t.Fatalf("intake: %v %+v", err, m)
	}
	return corpus, q, out
}

func TestGreedyKeep(t *testing.T) {
	f := &fake{cov: map[string][]int{
		"base": {1, 2},
		"c1":   {3},
		"c2":   {3, 4, 5},
		"c3":   {1, 2},
		"c4":   {4},
		"c5":   {6},
		"c6":   {7},
	}, failOn: "c5"}
	corpus, q, out := setup(t, map[string]string{"a": "c1", "b": "c2", "c": "c3", "d": "c4", "e": "c5", "g": "c6"})
	rep, err := Run(Options{Replayer: f, CorpusDir: corpus, Quarantine: q, OutDir: out, Include: regexpLib()})
	if err != nil {
		t.Fatal(err)
	}
	// base covers {0,1,2}; c2 adds 3 blocks (3,4,5), c6 adds 1 (7); c1, c3, c4 add nothing after that.
	if rep.BlocksTotal != 8 || rep.BaseCovered != 3 || rep.Candidates != 6 {
		t.Fatalf("%+v", rep)
	}
	if len(rep.Kept) != 2 || rep.Kept[0].Gain != 3 || rep.Kept[1].Gain != 1 || rep.Kept[0].Stmts != 6 {
		t.Fatalf("kept %+v", rep.Kept)
	}
	if len(rep.NoGain) != 3 || len(rep.Failed) != 1 {
		t.Fatalf("nogain=%d failed=%d", len(rep.NoGain), len(rep.Failed))
	}
	if rep.Estimated != 7 || rep.Measured != 7 || rep.DeltaBlocks != 4 || rep.DeltaStmts != 8 {
		t.Fatalf("delta %+v", rep)
	}
	for _, k := range rep.Kept {
		if _, err := os.Stat(filepath.Join(out, k.Path)); err != nil {
			t.Errorf("kept file missing: %v", err)
		}
	}
	if ents, _ := os.ReadDir(out); len(ents) != 3 { // 2 seeds + keep.json
		t.Errorf("out has %d entries", len(ents))
	}
	// 1 baseline + 6 candidates + 1 confirmation
	if f.calls != 8 {
		t.Errorf("replays = %d", f.calls)
	}
}

func TestNoGainKeepsNothing(t *testing.T) {
	f := &fake{cov: map[string][]int{"base": {1}, "c1": {1}}}
	corpus, q, out := setup(t, map[string]string{"a": "c1"})
	rep, err := Run(Options{Replayer: f, CorpusDir: corpus, Quarantine: q, OutDir: out})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Kept) != 0 || rep.DeltaBlocks != 0 || len(rep.NoGain) != 1 {
		t.Fatalf("%+v", rep)
	}
}

func TestTamperedCandidateRefused(t *testing.T) {
	f := &fake{cov: map[string][]int{"c1": {3}}}
	corpus, q, out := setup(t, map[string]string{"a": "c1"})
	m, _ := intake.ReadManifest(q)
	if err := os.WriteFile(filepath.Join(q, m.Accepted[0].Path), []byte(file("changed")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(Options{Replayer: f, CorpusDir: corpus, Quarantine: q, OutDir: out}); err == nil || !strings.Contains(err.Error(), "manifest sha256") {
		t.Fatalf("want tamper error, got %v", err)
	}
}

func TestMissingManifest(t *testing.T) {
	if _, err := Run(Options{Replayer: &fake{}, Quarantine: t.TempDir(), OutDir: t.TempDir()}); err == nil {
		t.Fatal("want error")
	}
}

func TestGoTestArgsAndGuard(t *testing.T) {
	g := GoTest{PkgDir: "p", Fuzz: "FuzzX", CoverPkg: "a/b,a/c"}
	want := []string{"test", "-run", "^FuzzX$", "-count=1", "-covermode=set", "-coverprofile=/t/c.out", "-coverpkg=a/b,a/c", "."}
	if got := g.Args("/t/c.out"); !reflect.DeepEqual(got, want) {
		t.Fatalf("args %v", got)
	}
	none := func(string) string { return "" }
	yes := func(string) string { return "1" }
	if Allowed("darwin", yes) == "" {
		t.Error("darwin must always be refused")
	}
	if Allowed("linux", none) == "" {
		t.Error("missing isolation flag must be refused")
	}
	if Allowed("linux", yes) != "" {
		t.Error("isolated linux must be allowed")
	}
	// Guard fires before any file is touched, wherever the tests run.
	if _, err := (GoTest{PkgDir: t.TempDir(), Fuzz: "F"}).Replay(nil); err == nil && os.Getenv(IsolationEnv) != "1" {
		t.Error("Replay ran without the isolation flag")
	}
}
