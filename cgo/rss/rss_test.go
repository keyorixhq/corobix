package rss_test

import (
	"testing"

	"github.com/keyorixhq/corobix/cgo/internal/badlib"
	"github.com/keyorixhq/corobix/cgo/rss"
)

func TestLeakOracleCatchesPlantedLeak(t *testing.T) {
	rep := rss.Leak(func() { badlib.LeakBad() }, rss.LeakOpts{})
	if !rep.Leaked() || rep.Words[0] != rss.RSSGrowth {
		t.Fatalf("planted 256 B/call leak not caught: %+v", rep)
	}
	if rep.LateBytesPerIter < 100 {
		t.Errorf("late slope %.1f B/iter: a real leak is still growing in the second half", rep.LateBytesPerIter)
	}
	if rep.CSideBytesPerIter < 100 || rep.CSideBytesPerIter > 600 {
		t.Errorf("slope %.1f B/iter, planted leak is 256", rep.CSideBytesPerIter)
	}
}

func TestLeakOracleQuietOnFixedTwin(t *testing.T) {
	rep := rss.Leak(func() { badlib.LeakOK() }, rss.LeakOpts{})
	if rep.Leaked() {
		t.Fatalf("false positive on the fixed twin: %+v", rep)
	}
}

func TestFloodCatchesThreadPinning(t *testing.T) {
	rep := rss.Flood(64, func() { badlib.BlockMS(300) }, 24)
	if !rep.Exceeded {
		t.Fatalf("64 concurrent blocking cgo calls should pin >24 threads: %+v", rep)
	}
}

func TestFloodQuietWhenCallsAreBounded(t *testing.T) {
	sem := make(chan struct{}, 4)
	rep := rss.Flood(64, func() {
		sem <- struct{}{}
		badlib.BlockMS(20)
		<-sem
	}, 24)
	if rep.Exceeded {
		t.Fatalf("false positive with a 4-slot limiter: %+v", rep)
	}
}
