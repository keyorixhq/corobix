//go:build covdemo

package cover_test

import (
	"testing"

	"github.com/keyorixhq/corobix/cgo/cover"
)

func TestEdgesSeeBranches(t *testing.T) {
	_, a := cover.Edges([]byte("xxxxxxxx"))
	_, b := cover.Edges([]byte("CGxxxxxx"))
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("edge table not working: %d and %d edges", len(a), len(b))
	}
	fresh := 0
	for i := range b {
		if b[i] != 0 && a[i] == 0 {
			fresh++
		}
	}
	if fresh == 0 {
		t.Fatal("an input that passes two more checks must reach a C edge the other did not")
	}
}

func TestGuidedSearchReachesTheBugBlindSearchDoesNot(t *testing.T) {
	execs, in := cover.Search(1, 200000, true)
	if execs < 0 || cover.Run(in) != cover.Found {
		t.Fatalf("coverage-guided search should reach the magic-prefixed bug within 200k executions, got %d", execs)
	}
	t.Logf("guided: found after %d executions", execs)
	if execs, _ := cover.Search(1, 200000, false); execs >= 0 {
		t.Fatalf("control: blind random search found a 2^-32 branch in %d tries; the setup is not a valid control", execs)
	}
}
