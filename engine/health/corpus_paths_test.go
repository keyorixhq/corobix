package health

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
)

// tree is every path under dir with the content of the files.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			m[rel+"/"] = ""
			return nil
		}
		b, err := os.ReadFile(p)
		m[rel] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// fakeFuzz replaces the fuzz run. Every changed copy "saves a failing input" under a new
// name, as go does, and then does what after says. The control writes nothing.
func fakeFuzz(t *testing.T, after func(copyNo int)) (copies *int) {
	t.Helper()
	old := fuzzOne
	t.Cleanup(func() { fuzzOne = old })
	copies = new(int)
	fuzzOne = func(root string, tg target.Target, _ time.Duration, o fzrun.Options) fzrun.Outcome {
		if o.Overlay == "" {
			return fzrun.Outcome{}
		}
		*copies++
		writeFiles(t, root, map[string]string{
			filepath.Join(tg.HarnessDir, "testdata", "fuzz", tg.FuzzFunc, "new"+string(rune('0'+*copies))): "go test fuzz v1\nstring(\"\")\n",
		})
		if after != nil {
			after(*copies)
		}
		return fzrun.Outcome{Class: "panic"}
	}
	return copies
}

func quiet(string, ...interface{}) {}

// A hand-written harness with seed files of its own: after the run its directory is
// exactly what it was, whatever level of testdata existed before.
func TestRunKeepsWhatWasThere(t *testing.T) {
	const seed = "go test fuzz v1\nstring(\"a\")\n"
	for name, files := range map[string]map[string]string{
		"committed seeds": {
			"h/testdata/fuzz/FuzzPick/committed":        seed,
			"h/testdata/fuzz/FuzzPick/0123456789abcdef": seed, // named like one go writes
			"h/testdata/fuzz/FuzzOther/committed":       seed,
			"h/testdata/golden.txt":                     "x",
		},
		"empty seed directory":   {"h/testdata/fuzz/FuzzPick/": ""},
		"testdata without fuzz":  {"h/testdata/golden.txt": "x"},
		"fuzz of another target": {"h/testdata/fuzz/FuzzOther/committed": seed},
		"no testdata at all":     {},
	} {
		t.Run(name, func(t *testing.T) {
			root, _, tg := pickModule(t, 1, 2)
			for f, body := range files {
				if f[len(f)-1] == '/' {
					if err := os.MkdirAll(filepath.Join(root, f), 0o755); err != nil {
						t.Fatal(err)
					}
					continue
				}
				writeFiles(t, root, map[string]string{f: body})
			}
			before := tree(t, filepath.Join(root, "h"))
			copies := fakeFuzz(t, nil)
			if _, err := RunWith(root, tg, time.Second, 0, quiet, Options{}); err != nil {
				t.Fatal(err)
			}
			if *copies != 2 {
				t.Fatalf("%d copies run", *copies)
			}
			if after := tree(t, filepath.Join(root, "h")); !reflect.DeepEqual(before, after) {
				t.Errorf("the harness directory changed:\nbefore %v\nafter  %v", keys(before), keys(after))
			}
		})
	}
}

func keys(m map[string]string) (k []string) {
	for n := range m {
		k = append(k, n)
	}
	return k
}

// Each copy starts without the files of the copies before it.
func TestCopiesDoNotSeeEarlierInputs(t *testing.T) {
	root, _, tg := pickModule(t, 1, 2)
	dir := filepath.Join(root, "h", "testdata", "fuzz", "FuzzPick")
	fakeFuzz(t, func(n int) {
		es, err := os.ReadDir(dir)
		if err != nil || len(es) != 1 {
			t.Errorf("copy %d sees %d files (%v), want only its own", n, len(es), err)
		}
	})
	if _, err := RunWith(root, tg, time.Second, 0, quiet, Options{}); err != nil {
		t.Fatal(err)
	}
}

// A run that stops in the middle of a copy, before the cleanup after that copy, still
// removes the file: the deferred restore does it.
func TestCleanupWhenACopyPanics(t *testing.T) {
	root, _, tg := pickModule(t, 1, 2)
	fakeFuzz(t, func(int) { panic("boom") })
	func() {
		defer func() {
			if recover() == nil {
				t.Error("expected the panic to come through")
			}
		}()
		_, _ = RunWith(root, tg, time.Second, 0, quiet, Options{})
	}()
	if _, err := os.Lstat(filepath.Join(root, "h", "testdata")); !os.IsNotExist(err) {
		t.Errorf("h/testdata is left behind: %v", err)
	}
}

// SIGINT or SIGTERM during a copy: its file is removed, no further copy runs.
func TestCleanupOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			root, _, tg := pickModule(t, 1, 2)
			copies := fakeFuzz(t, func(int) {
				if err := syscall.Kill(os.Getpid(), sig); err != nil {
					t.Fatal(err)
				}
				time.Sleep(200 * time.Millisecond) // delivery is asynchronous
			})
			_, err := RunWith(root, tg, time.Second, 0, quiet, Options{})
			if !errors.Is(err, ErrInterrupted) {
				t.Errorf("err = %v, want ErrInterrupted", err)
			}
			if *copies != 1 {
				t.Errorf("%d copies run, want 1", *copies)
			}
			if _, err := os.Lstat(filepath.Join(root, "h", "testdata")); !os.IsNotExist(err) {
				t.Errorf("h/testdata is left behind: %v", err)
			}
		})
	}
}

// If the seed directory cannot be listed, no copy runs: nothing could be removed safely.
func TestNoCopyWithoutASnapshot(t *testing.T) {
	root, _, tg := pickModule(t, 1, 2)
	writeFiles(t, root, map[string]string{"h/testdata/fuzz/FuzzPick": "a file where the directory belongs"})
	copies := fakeFuzz(t, nil)
	if _, err := RunWith(root, tg, time.Second, 0, quiet, Options{}); err == nil || *copies != 0 {
		t.Errorf("err = %v, copies = %d", err, *copies)
	}
	if _, err := os.Stat(filepath.Join(root, "h", "testdata", "fuzz", "FuzzPick")); err != nil {
		t.Error(err)
	}
}

// restore removes new regular files only: a new directory stays, and so do the
// directories above it.
func TestRestoreLeavesDirectories(t *testing.T) {
	root := t.TempDir()
	c, err := snapshotCorpus(root, target.Target{HarnessDir: "h", FuzzFunc: "FuzzX"})
	if err != nil {
		t.Fatal(err)
	}
	writeFiles(t, root, map[string]string{"h/testdata/fuzz/FuzzX/new": "n", "h/testdata/fuzz/FuzzX/sub/f": "s", "h/testdata/other": "o"})
	for i := 0; i < 2; i++ {
		if err := c.restore(); err != nil {
			t.Fatal(err)
		}
	}
	got := tree(t, filepath.Join(root, "h", "testdata"))
	want := map[string]string{"./": "", "fuzz/": "", "fuzz/FuzzX/": "", "fuzz/FuzzX/sub/": "", "fuzz/FuzzX/sub/f": "s", "other": "o"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}
