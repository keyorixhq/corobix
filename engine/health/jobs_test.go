package health

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/telemetry"
)

// manyCopies is the pickModule module with one more condition per number: n changed copies.
func manyCopies(t *testing.T, n int) (string, target.Target) {
	t.Helper()
	root, _, tg := pickModule(t, 1, 2)
	lib := "package lib\n\nfunc Pick(x int) int {\n\tr := 0\n"
	for i := 1; i <= n; i++ {
		lib += fmt.Sprintf("\tif x == %d {\n\t\tr += %d0\n\t}\n", i, i)
	}
	lib += "\treturn r\n}\n"
	writeFiles(t, root, map[string]string{"lib/a.go": lib})
	return root, tg
}

func copyNo(o fzrun.Options) int {
	n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(o.Overlay), "overlay"), ".json"))
	return n
}

// fakeRunner is a fuzz run that takes time, records how many run at once and where, and
// saves a failing input in the harness directory it was given.
type fakeRunner struct {
	mu       sync.Mutex
	active   int
	peak     int
	started  []int
	finished int32
	dirs     map[int]string
	parallel map[int]int
	envs     map[int][]string
	hook     func(no int)
}

func (f *fakeRunner) envOf(no int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.envs[no]
}

func (f *fakeRunner) install(t *testing.T, root string, delay func(no int) time.Duration) {
	t.Helper()
	old := fuzzOne
	t.Cleanup(func() { fuzzOne = old })
	f.dirs, f.parallel, f.envs = map[int]string{}, map[int]int{}, map[int][]string{}
	fuzzOne = func(r string, tg target.Target, _ time.Duration, o fzrun.Options) fzrun.Outcome {
		if o.Overlay == "" {
			return fzrun.Outcome{}
		}
		no := copyNo(o)
		f.mu.Lock()
		f.active++
		if f.active > f.peak {
			f.peak = f.active
		}
		f.started = append(f.started, no)
		f.dirs[no] = tg.HarnessDir
		f.parallel[no] = o.Parallel
		f.envs[no] = o.Env
		f.mu.Unlock()
		defer func() {
			f.mu.Lock()
			f.active--
			f.mu.Unlock()
			atomic.AddInt32(&f.finished, 1)
		}()
		dir := filepath.Join(r, tg.HarnessDir, "testdata", "fuzz", tg.FuzzFunc)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("crash%d", no)), []byte("x"), 0o644); err != nil {
			t.Error(err)
		}
		if f.hook != nil {
			f.hook(no)
		}
		time.Sleep(delay(no))
		// A copy sees its own input and nobody else's.
		es, _ := os.ReadDir(dir)
		if len(es) != 1 || es[0].Name() != fmt.Sprintf("crash%d", no) {
			t.Errorf("copy %d sees %d files in %s", no, len(es), dir)
		}
		if no%2 == 0 {
			return fzrun.Outcome{Class: "panic"}
		}
		return fzrun.Outcome{}
	}
}

// Jobs 3: never more than 3 at once, each in a private directory, the report is the one of
// a sequential run and in the order of the copies although they end in the reverse order.
func TestJobsBoundOrderAndPrivateDirs(t *testing.T) {
	root, tg := manyCopies(t, 8)
	var seq Report
	{
		f := &fakeRunner{}
		f.install(t, root, func(int) time.Duration { return time.Millisecond })
		var err error
		if seq, err = RunWith(root, tg, time.Second, 0, quiet, Options{}); err != nil {
			t.Fatal(err)
		}
		if f.peak != 1 {
			t.Fatalf("default ran %d at once", f.peak)
		}
		for no, d := range f.dirs {
			if d != "h" {
				t.Errorf("default run: copy %d used %q, not the harness directory", no, d)
			}
		}
	}
	before := tree(t, root)
	f := &fakeRunner{}
	f.install(t, root, func(no int) time.Duration { return time.Duration(9-no) * 15 * time.Millisecond })
	par, err := RunWith(root, tg, time.Second, 0, quiet, Options{Jobs: 3, Parallel: 2})
	if err != nil {
		t.Fatal(err)
	}
	if f.peak > 3 || f.peak < 2 {
		t.Errorf("peak concurrency %d, want 2..3", f.peak)
	}
	if len(f.started) != 8 {
		t.Fatalf("%d copies run", len(f.started))
	}
	seen := map[string]int{}
	for no, d := range f.dirs {
		if d == "h" || !strings.HasPrefix(d, "h-j") {
			t.Errorf("copy %d ran in %q, want a private directory", no, d)
		}
		seen[d]++
		if f.parallel[no] != 2 {
			t.Errorf("copy %d got parallel %d", no, f.parallel[no])
		}
	}
	if len(seen) > 3 {
		t.Errorf("%d private directories for 3 jobs: %v", len(seen), seen)
	}
	seq.Totals, par.Totals = nil, nil
	if !reflect.DeepEqual(seq, par) {
		t.Errorf("report differs between 1 and 3 jobs:\n%+v\n%+v", seq, par)
	}
	if after := tree(t, root); !reflect.DeepEqual(before, after) {
		t.Errorf("the module changed: %v -> %v", keys(before), keys(after))
	}
	for i := 1; i < len(par.Results); i++ {
		if par.Results[i-1].Line > par.Results[i].Line {
			t.Errorf("results are not in the order of the copies")
		}
	}
}

// A signal while copies run: no further copy is started, the running ones finish and clean
// up, and nothing is left behind.
func TestJobsSignalDrains(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			root, tg := manyCopies(t, 8)
			before := tree(t, root)
			f := &fakeRunner{}
			var once sync.Once
			var ready sync.WaitGroup
			ready.Add(2)
			f.hook = func(no int) {
				ready.Done() // the first two copies are both running
				ready.Wait()
				once.Do(func() {
					if err := syscall.Kill(os.Getpid(), sig); err != nil {
						t.Error(err)
					}
					time.Sleep(200 * time.Millisecond) // delivery is asynchronous
				})
			}
			f.install(t, root, func(int) time.Duration { return 50 * time.Millisecond })
			_, err := RunWith(root, tg, time.Second, 0, quiet, Options{Jobs: 2})
			if !errors.Is(err, ErrInterrupted) {
				t.Fatalf("err = %v, want ErrInterrupted", err)
			}
			if len(f.started) != 2 {
				t.Errorf("%d copies started, want the 2 that were running", len(f.started))
			}
			if int(atomic.LoadInt32(&f.finished)) != len(f.started) {
				t.Errorf("started %d, finished %d", len(f.started), f.finished)
			}
			if after := tree(t, root); !reflect.DeepEqual(before, after) {
				t.Errorf("left behind: %v -> %v", keys(before), keys(after))
			}
		})
	}
}

// A private directory that already exists is not overwritten or removed.
func TestJobsRefusesExistingPrivateDir(t *testing.T) {
	root, tg := manyCopies(t, 4)
	writeFiles(t, root, map[string]string{"h-j0/keep.txt": "mine"})
	f := &fakeRunner{}
	f.install(t, root, func(int) time.Duration { return time.Millisecond })
	_, err := RunWith(root, tg, time.Second, 0, quiet, Options{Jobs: 2})
	if err == nil || !strings.Contains(err.Error(), "h-j0") {
		t.Fatalf("err = %v", err)
	}
	if b, e := os.ReadFile(filepath.Join(root, "h-j0", "keep.txt")); e != nil || string(b) != "mine" {
		t.Errorf("the existing directory was touched: %v", e)
	}
}

// The report as bytes (JSON, what the text is rendered from) is the same for 1 and 4 jobs and
// for two different finish orders; the timing totals are the only part that is wall time.
// Every concurrent copy has its own TMPDIR (GOCACHE with PrivateCache) that is gone at the end,
// and each copy has one start and one end in the telemetry.
func TestJobsReportBytesIdenticalShuffledPrivateEnvTelemetry(t *testing.T) {
	root, tg := manyCopies(t, 8)
	bytesOf := func(r Report) string {
		r.Totals = nil
		b, err := json.MarshalIndent(r, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	var want string
	{
		f := &fakeRunner{}
		f.install(t, root, func(int) time.Duration { return time.Millisecond })
		r, err := RunWith(root, tg, time.Second, 0, quiet, Options{})
		if err != nil {
			t.Fatal(err)
		}
		want = bytesOf(r)
		for no := range f.dirs {
			if f.envOf(no) != nil {
				t.Errorf("--jobs 1 gave copy %d a private environment %v", no, f.envOf(no))
			}
		}
	}
	for _, order := range [][]int{{3, 1, 4, 7, 0, 6, 2, 5}, {7, 6, 5, 4, 3, 2, 1, 0}} {
		f := &fakeRunner{}
		f.install(t, root, func(no int) time.Duration { return time.Duration(order[no%8]) * 12 * time.Millisecond })
		w, err := telemetry.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		r, err := RunWith(root, tg, time.Second, 0, quiet, Options{Jobs: 4, Parallel: 2, PrivateCache: true, Telemetry: w})
		if err != nil {
			t.Fatal(err)
		}
		if got := bytesOf(r); got != want {
			t.Errorf("order %v: report bytes differ between 1 and 4 jobs:\n%s\n---\n%s", order, want, got)
		}
		tmps := map[string]bool{}
		for no := 0; no < 8; no++ {
			var tmp, cache string
			for _, kv := range f.envOf(no) {
				if strings.HasPrefix(kv, "TMPDIR=") {
					tmp = strings.TrimPrefix(kv, "TMPDIR=")
				}
				if strings.HasPrefix(kv, "GOCACHE=") {
					cache = strings.TrimPrefix(kv, "GOCACHE=")
				}
			}
			if tmp == "" || cache == "" {
				t.Errorf("copy %d has no private TMPDIR/GOCACHE: %v", no, f.envOf(no))
			}
			tmps[tmp] = true
		}
		if len(tmps) > 4 {
			t.Errorf("%d private TMPDIRs for 4 slots", len(tmps))
		}
		for d := range tmps {
			if _, err := os.Stat(d); err == nil {
				t.Errorf("private directory %s left behind", d)
			}
		}
		ev, _ := os.ReadFile(filepath.Join(w.Dir(), telemetry.EventsFile))
		for no := 1; no <= 8; no++ { // the id is the number of the copy, from 1
			id := fmt.Sprintf(`"health-mutant","event":"%%s","id":"lib.Pick#%d"`, no)
			for _, e := range []string{"start", "end"} {
				if c := strings.Count(string(ev), fmt.Sprintf(id, e)); c != 1 {
					t.Errorf("copy %d: %d %s events, want 1\n%s", no, c, e, ev)
				}
			}
		}
	}
}
