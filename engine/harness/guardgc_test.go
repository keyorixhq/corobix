package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/discover"
)

// Each fixture switches the collector off for its whole process, so what the
// out-of-memory guard sees does not depend on how busy the machine is, and sleeps
// with its memory in the state under test so that the guard polls it (every 20 ms)
// several times.
const guardFixturePrelude = `package gcfix

import (
	"runtime"
	"runtime/debug"
	"time"
)

func init() { debug.SetGCPercent(-1) }

var held [][]byte
var sink []byte

func hold() { time.Sleep(300 * time.Millisecond) }

func numGC() uint32 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.NumGC
}

// waitGC waits (at most 2 s) until a collection has finished since gc0. Memory
// that is allocated while the guard's collection runs counts as live, so a fixture
// that wants its garbage to be dead when the guard decides must stop allocating
// until the collection is over.
func waitGC(gc0 uint32) {
	for i := 0; i < 200 && numGC() == gc0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
}

`

var guardFixtures = []struct {
	name string
	body string
	// wantGuard is true when the target really holds more than the limit.
	wantGuard bool
}{
	{
		// 80 MiB allocated in 4 MiB pieces, each dead as soon as the next is
		// made: no more than one piece is live. HeapAlloc still shows all of it
		// because nothing has been swept.
		name: "garbage",
		body: `func Run(b []byte) int {
	gc0 := numGC()
	for i := 0; i < 20; i++ {
		m := make([]byte, 4<<20)
		m[0] = byte(i)
		sink = m
	}
	sink = nil
	waitGC(gc0)
	hold()
	return len(b)
}
`,
	},
	{
		// 96 MiB kept reachable while the call sleeps.
		name:      "live",
		wantGuard: true,
		body: `func Run(b []byte) int {
	held = nil
	for i := 0; i < 24; i++ {
		m := make([]byte, 4<<20)
		m[0] = byte(i)
		held = append(held, m)
	}
	hold()
	return len(held)
}
`,
	},
	{
		// One block of 100 MiB, allocated at once.
		name:      "one-block",
		wantGuard: true,
		body: `func Run(b []byte) int {
	m := make([]byte, 100<<20)
	m[0] = 1
	sink = m
	hold()
	return len(sink)
}
`,
	},
	{
		// Live memory above the limit and garbage on top of it.
		name:      "live-and-garbage",
		wantGuard: true,
		body: `func Run(b []byte) int {
	held = nil
	for i := 0; i < 24; i++ {
		m := make([]byte, 4<<20)
		m[0] = byte(i)
		held = append(held, m)
	}
	for i := 0; i < 8; i++ {
		sink = make([]byte, 4<<20)
	}
	sink = nil
	hold()
	return len(held)
}
`,
	},
}

// The out-of-memory guard compares HeapAlloc with the limit, and HeapAlloc counts
// garbage that the collector has not swept. It must collect once and then decide:
// garbage must not be reported as memory use, live memory above the limit must be.
func TestOOMGuardCollectsBeforeItDecides(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool several times")
	}
	t.Setenv("CRBXFZ_HEAP_MIB", "64")
	for _, fx := range guardFixtures {
		t.Run(fx.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for name, body := range map[string]string{
				"go.mod": "module example.com/gcfix\n\ngo 1.22\n",
				"fx.go":  guardFixturePrelude + fx.body,
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			seeds := filepath.Join(t.TempDir(), "seeds")
			if err := os.MkdirAll(seeds, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(seeds, "s1"), []byte("abcdefgh"), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := discover.Scan(discover.Options{Root: root, Max: 10})
			if err != nil {
				t.Fatal(err)
			}
			var found bool
			for _, tg := range res.Targets {
				found = found || tg.Name == "Run"
			}
			if len(res.Targets) != 1 || !found {
				t.Fatalf("expected the one target Run, got %d targets", len(res.Targets))
			}
			if err := Generate(root, res.Targets, Options{SeedDir: seeds}); err != nil {
				t.Fatal(err)
			}
			tg := res.Targets[0]
			rel := "./" + filepath.ToSlash(tg.HarnessDir)
			out, err := RunGo(root, 3*time.Minute, GoEnv(), "test", "-count=1", "-timeout=120s", "-run", "^"+tg.FuzzFunc+"$", rel)
			guarded := strings.Contains(out, "crbx-fz: out-of-memory guard: heap above 64 MiB during")
			switch {
			case fx.wantGuard && !guarded:
				t.Fatalf("memory that is live above the limit was not reported (err=%v):\n%s", err, firstLines(out, 12))
			case !fx.wantGuard && guarded:
				t.Fatalf("garbage that is not swept yet was reported as memory use:\n%s", firstLines(out, 3))
			case !fx.wantGuard && err != nil:
				t.Fatalf("the harness run failed for another reason: %v\n%s", err, firstLines(out, 12))
			}
		})
	}
}
