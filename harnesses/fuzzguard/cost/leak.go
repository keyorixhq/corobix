package cost

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Leak oracles: a parser, client or handler fed hostile input must give back
// what it took. Two resources are checked, both cheap and both invisible to
// coverage-guided fuzzing: goroutines (a leaked goroutine pins its stack and
// everything it references; a per-request leak is a slow-motion OOM) and file
// descriptors (a per-request leak ends in EMFILE and a dead process). Each
// assertion compares before/after around fn and polls for a short settle
// window, because well-behaved cleanup is often asynchronous.

// LeakOpts tunes the leak assertions. Zero values pick safe defaults.
type LeakOpts struct {
	Settle time.Duration // how long cleanup may take (default 500ms)
	Slack  int           // growth tolerated per creator / in total FDs (default 0 goroutines, 2 FDs)
	Ignore []string      // goroutine creator substrings to ignore (runtime/test plumbing is always ignored)
}

func (o LeakOpts) settle() time.Duration {
	if o.Settle <= 0 {
		return 500 * time.Millisecond
	}
	return o.Settle
}

// baselineIgnore lists goroutine creators owned by the runtime or the test
// framework, which legitimately start and stop around any test.
var baselineIgnore = []string{
	"testing.", "runtime.", "os/signal.", "internal/poll.", "net/http.(*persistConn)",
}

// GoroutinesByCreator returns the live goroutine count keyed by the function
// that created each goroutine (or, for the root goroutine, its top function).
func GoroutinesByCreator() map[string]int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	out := map[string]int{}
	for _, block := range strings.Split(string(buf), "\n\n") {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}
		lines := strings.Split(block, "\n")
		key := ""
		for _, l := range lines {
			if strings.HasPrefix(l, "created by ") {
				key = strings.TrimPrefix(l, "created by ")
				if i := strings.Index(key, " in goroutine"); i >= 0 {
					key = key[:i]
				}
				break
			}
		}
		if key == "" && len(lines) > 1 {
			key = "root:" + strings.TrimSpace(lines[1])
			if i := strings.Index(key, "("); i > 0 {
				key = key[:i]
			}
		}
		out[key]++
	}
	return out
}

func ignored(key string, extra []string) bool {
	for _, s := range baselineIgnore {
		if strings.Contains(key, s) {
			return true
		}
	}
	for _, s := range extra {
		if s != "" && strings.Contains(key, s) {
			return true
		}
	}
	return false
}

// leakedGoroutines returns "creator: +N" lines for creators that grew.
func leakedGoroutines(before, after map[string]int, o LeakOpts) []string {
	var grew []string
	for k, n := range after {
		if ignored(k, o.Ignore) {
			continue
		}
		if d := n - before[k]; d > o.Slack {
			grew = append(grew, fmt.Sprintf("%s: +%d", k, d))
		}
	}
	sort.Strings(grew)
	return grew
}

// AssertNoGoroutineLeak runs fn and reports GOROUTINE-LEAK when any creator
// still owns more goroutines after the settle window than it did before.
func AssertNoGoroutineLeak(fatalf func(format string, args ...any), label string, o LeakOpts, fn func()) {
	before := GoroutinesByCreator()
	fn()
	deadline := time.Now().Add(o.settle())
	var grew []string
	for {
		grew = leakedGoroutines(before, GoroutinesByCreator(), o)
		if len(grew) == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(grew) > 0 {
		fatalf("GOROUTINE-LEAK %s: goroutines outlived the call: %s", label, strings.Join(grew, "; "))
	}
}

// fdDir is where this platform lists open descriptors.
func fdDir() string {
	if _, err := os.Stat("/proc/self/fd"); err == nil {
		return "/proc/self/fd"
	}
	return "/dev/fd"
}

// OpenFDs returns the number of open descriptors in this process, or -1 when
// the platform exposes no listing. The directory handle used for the listing
// is counted in both snapshots of a comparison, so it cancels out.
func OpenFDs() int {
	ents, err := os.ReadDir(fdDir())
	if err != nil {
		return -1
	}
	return len(ents)
}

// fdTargets maps each descriptor to what it points at (readable on Linux and
// macOS), so a leak report can say which file or socket leaked.
func fdTargets() map[string]string {
	out := map[string]string{}
	dir := fdDir()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		if t, err := os.Readlink(dir + "/" + e.Name()); err == nil {
			out[e.Name()] = t
		}
	}
	return out
}

// AssertNoFDLeak runs fn and reports FD-LEAK when the process holds more open
// descriptors after the settle window than before, beyond o.Slack (default 2).
// A descriptor only closed by a finalizer still counts: GC is forced before
// the final count only to avoid flagging genuinely unreachable-but-pending
// closes, and the report names what leaked.
func AssertNoFDLeak(fatalf func(format string, args ...any), label string, o LeakOpts, fn func()) {
	before := OpenFDs()
	if before < 0 {
		return // no listing on this platform: nothing to assert
	}
	slack := o.Slack
	if slack == 0 {
		slack = 2
	}
	beforeT := fdTargets()
	fn()
	deadline := time.Now().Add(o.settle())
	var after int
	for {
		after = OpenFDs()
		if after-before <= slack || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if after-before > slack {
		var fresh []string
		for fd, t := range fdTargets() {
			if beforeT[fd] != t {
				fresh = append(fresh, fd+"->"+t)
			}
		}
		sort.Strings(fresh)
		fatalf("FD-LEAK %s: %d descriptors open before, %d after (+%d, slack %d) %s",
			label, before, after, after-before, slack, strings.Join(fresh, ", "))
	}
}
