package boundary_test

import (
	"testing"

	"github.com/keyorixhq/corobix/cgo/boundary"
	"github.com/keyorixhq/corobix/cgo/internal/badlib"
)

func probeBad(b []byte) (int64, error) { return badlib.ReportLenBad(b), nil }
func probe16(b []byte) (int64, error)  { return badlib.ReportLen16Bad(b), nil }
func probeOK(b []byte) (int64, error)  { return badlib.ReportLenOK(b) }

func words(fs []boundary.SizeFinding) map[uint64]string {
	m := map[uint64]string{}
	for _, f := range boundary.Findings(fs) {
		m[f.Len] = f.Word
	}
	return m
}

func TestSizeSweepCatchesIntTruncation(t *testing.T) {
	fs := boundary.SizeSweep(probeBad, nil)
	m := words(fs)
	if m[1<<31] != boundary.Negative || m[1<<31+1] != boundary.Negative {
		t.Errorf("2^31 and 2^31+1 should come out negative through C.int: %v", m)
	}
	if m[1<<32] != boundary.Truncated || m[1<<32+1] != boundary.Truncated {
		t.Errorf("2^32 and 2^32+1 should come out truncated: %v", m)
	}
	if _, bad := m[1<<31-1]; bad {
		t.Errorf("2^31-1 fits in C.int and must not be flagged")
	}
}

func TestSizeSweepCatchesUnsignedShortTruncation(t *testing.T) {
	m := words(boundary.SizeSweep(probe16, nil))
	if m[1<<16] != boundary.Truncated || m[1<<16+1] != boundary.Truncated {
		t.Errorf("2^16 and 2^16+1 should be truncated through unsigned short: %v", m)
	}
	if _, bad := m[1<<16-1]; bad {
		t.Errorf("2^16-1 fits and must not be flagged")
	}
}

func TestSizeSweepQuietOnSizeTWrapper(t *testing.T) {
	fs := boundary.SizeSweep(probeOK, nil)
	if got := boundary.Findings(fs); len(got) != 0 {
		t.Fatalf("false positive on the size_t twin: %v", got)
	}
	for _, f := range fs {
		if f.Word == boundary.NotRun {
			t.Logf("length %d not run on this machine", f.Len)
		}
	}
}

var seeds = []string{"a/b", "a..b", "safe", "../x", ""}

func TestNULDiffCatchesCStringTruncation(t *testing.T) {
	fs := boundary.NULDiff(badlib.PathSafeBad, badlib.PathSafeModel, seeds)
	if len(fs) == 0 {
		t.Fatal("PathSafeBad checks only the text before an embedded NUL; the differential must see it")
	}
}

func TestNULDiffQuietOnNULRejectingTwin(t *testing.T) {
	if fs := boundary.NULDiff(badlib.PathSafeOK, badlib.PathSafeModel, seeds); len(fs) != 0 {
		t.Fatalf("false positive on the twin: %v", fs)
	}
}

func TestPanicThroughCSkipsCFrame(t *testing.T) {
	badlib.Safe = false
	badlib.Hook = func(int) int { panic("callback failed") }
	rep := boundary.PanicThroughC(func() { badlib.WithCallback(1) }, badlib.LiveResources, badlib.ResetResources)
	if !rep.Recovered || !rep.Failed() {
		t.Fatalf("planted bug: the panic skips the C release; got %+v", rep)
	}
}

func TestPanicThroughCQuietWhenCallbackRecovers(t *testing.T) {
	badlib.Safe = true
	defer func() { badlib.Safe = false }()
	badlib.Hook = func(int) int { panic("callback failed") }
	rep := boundary.PanicThroughC(func() { badlib.WithCallback(1) }, badlib.LiveResources, badlib.ResetResources)
	if rep.Failed() {
		t.Fatalf("false positive on the recovering twin: %+v", rep)
	}
}

func TestReentryChainsComplete(t *testing.T) {
	badlib.Safe = false
	badlib.Hook = func(d int) int { return badlib.Reenter(d) }
	if fs := boundary.Reentry(badlib.Reenter, 60); len(fs) != 0 {
		t.Fatalf("C->Go->C chains gave wrong depths: %v", fs)
	}
}
