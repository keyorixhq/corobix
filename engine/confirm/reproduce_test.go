package confirm

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/repro"
	"github.com/keyorixhq/corobix/engine/target"
)

type call struct{ run string }

// fake plays the go tool: it answers per -run expression and checks the input is in the corpus.
func fake(t *testing.T, root string, tg target.Target, cold, warm func(i int) (string, error)) (Runner, *[]call) {
	var calls []call
	nc, nw := 0, 0
	return func(dir string, env []string, args ...string) (string, error) {
		var run string
		for i, a := range args {
			if a == "-run" {
				run = args[i+1]
			}
		}
		calls = append(calls, call{run})
		ents, _ := os.ReadDir(filepath.Join(root, tg.HarnessDir, "testdata", "fuzz", tg.FuzzFunc))
		if len(ents) != 1 {
			t.Errorf("the input is not in the corpus during the run: %d files", len(ents))
		}
		if strings.Contains(run, "/") {
			nc++
			return cold(nc)
		}
		nw++
		return warm(nw)
	}, &calls
}

func fixture(t *testing.T) (string, target.Target, string) {
	root := t.TempDir()
	tg := target.Target{FuzzFunc: "FuzzX", HarnessDir: "h"}
	in := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(in, []byte("go test fuzz v1\n[]byte(\"SECRET-BYTES\")\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, tg, in
}

func runLine(root string, tg target.Target, name string) string {
	return "=== RUN   " + tg.FuzzFunc + "/" + name + "\n"
}

func TestReproduceDefaultMatrix(t *testing.T) {
	root, tg, in := fixture(t)
	var name string
	r, calls := fake(t, root, tg,
		func(i int) (string, error) {
			if i == 2 { // one of three cold runs fails
				return runLine(root, tg, name) + "--- FAIL: FuzzX/" + name + "\n", errors.New("exit status 1")
			}
			return runLine(root, tg, name) + "--- PASS\n", nil
		},
		func(int) (string, error) { return "--- PASS: FuzzX\n", nil })
	// the name is derived from the hash of the input
	name = "crbxfz_repro_" + repro.HashInput(mustRead(t, in))[:16]
	recs, err := Reproduce(root, tg, in, "Oracle Mismatch", ReproOptions{Runner: r, Commit: "23fb8b9", Now: func() time.Time { return time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Mode != repro.ColdInput || recs[0].Runs != 3 || recs[0].Fails != 1 || recs[1].Mode != repro.WarmFunction || recs[1].Runs != 1 || recs[1].Fails != 0 {
		t.Fatalf("records: %+v", recs)
	}
	if recs[0].Class != "oracle-mismatch" || recs[0].Date != "2026-12-12" || recs[0].Function != "FuzzX" {
		t.Errorf("record fields: %+v", recs[0])
	}
	// the single-input form for the cold runs, the whole function for the warm run
	want := []string{"^FuzzX$/^" + name + "$", "^FuzzX$/^" + name + "$", "^FuzzX$/^" + name + "$", "^FuzzX$"}
	for i, c := range *calls {
		if i >= len(want) || c.run != want[i] {
			t.Errorf("call %d: -run %q, want %q", i, c.run, want[i])
		}
	}
	if len(*calls) != 4 {
		t.Errorf("%d runs, want 4", len(*calls))
	}
	// the records hold the hash and never the bytes
	for _, rc := range recs {
		if err := rc.Validate(); err != nil {
			t.Error(err)
		}
	}
	// the input is gone from the corpus afterwards
	if ents, _ := os.ReadDir(filepath.Join(root, tg.HarnessDir, "testdata", "fuzz", tg.FuzzFunc)); len(ents) != 0 {
		t.Errorf("the copied input was left in the corpus")
	}
	v, err := repro.Derive(recs)
	if err != nil || v.Kind != repro.Transient {
		t.Errorf("derived %v %v", v.Kind, err)
	}
}

// A -run expression that matches nothing exits 0: that is not a clean replay.
func TestReproduceInputNotFoundIsNotClean(t *testing.T) {
	root, tg, in := fixture(t)
	r, _ := fake(t, root, tg,
		func(int) (string, error) { return "testing: warning: no tests to run\nPASS\n", nil },
		func(int) (string, error) { return "PASS\n", nil })
	if recs, err := Reproduce(root, tg, in, "panic", ReproOptions{Runner: r, Commit: "23fb8b9"}); err == nil {
		t.Fatalf("a run that never ran the input was recorded: %+v", recs)
	}
}

// A build failure is not "did not reproduce".
func TestReproduceBuildFailureIsAnError(t *testing.T) {
	root, tg, in := fixture(t)
	r, _ := fake(t, root, tg,
		func(int) (string, error) { return "build failed\n", errors.New("exit status 2") },
		func(int) (string, error) { return "build failed\n", errors.New("exit status 2") })
	if recs, err := Reproduce(root, tg, in, "panic", ReproOptions{Runner: r, Commit: "23fb8b9"}); err == nil {
		t.Fatalf("a build failure was recorded: %+v", recs)
	}
}

func TestReproduceDeterministic(t *testing.T) {
	root, tg, in := fixture(t)
	name := "crbxfz_repro_" + repro.HashInput(mustRead(t, in))[:16]
	fail := func(int) (string, error) { return runLine(root, tg, name) + "panic: x\n", errors.New("exit status 2") }
	r, _ := fake(t, root, tg, fail, fail)
	recs, err := Reproduce(root, tg, in, "panic", ReproOptions{Runner: r, Commit: "23fb8b9"})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := repro.Derive(recs); v.Kind != repro.Deterministic {
		t.Errorf("verdict %s", v.Kind)
	}
}

func TestReplayLines(t *testing.T) {
	tg := target.Target{FuzzFunc: "FuzzX", HarnessDir: "h"}
	if got := strings.Join(ColdArgs(tg, "in_1", nil), " "); got != "test -count=1 -v -run ^FuzzX$/^in_1$ ./h" {
		t.Errorf("cold: %s", got)
	}
	if got := strings.Join(WarmArgs(tg, nil), " "); got != "test -count=1 -v -run ^FuzzX$ ./h" {
		t.Errorf("warm: %s", got)
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
