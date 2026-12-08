package conc_test

import (
	"testing"

	"github.com/keyorixhq/corobix/cgo/conc"
	"github.com/keyorixhq/corobix/cgo/internal/badlib"
)

var ids = []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}

func TestCatchesNonReentrantStaticBuffer(t *testing.T) {
	fs := conc.Differential(8, 200, ids, badlib.FmtIDBad)
	if len(fs) == 0 {
		t.Fatal("the static buffer is shared; parallel calls must disagree with serial ones")
	}
}

func TestQuietOnReentrantTwin(t *testing.T) {
	if fs := conc.Differential(8, 200, ids, badlib.FmtIDOK); len(fs) != 0 {
		t.Fatalf("false positive on the reentrant twin: %v", fs)
	}
}
