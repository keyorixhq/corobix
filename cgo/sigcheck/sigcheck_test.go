package sigcheck_test

import (
	"testing"

	"github.com/keyorixhq/corobix/cgo/internal/badlib"
	"github.com/keyorixhq/corobix/cgo/sigcheck"
)

func TestPlantedHandlerClobberIsCaught(t *testing.T) {
	// Runs last in this process: it really replaces the SIGSEGV handler.
	// The child-process variant in death_test covers the consequences.
	cs := sigcheck.Findings(sigcheck.Guard(badlib.InstallBadHandler))
	if len(cs) != 1 || cs[0].Verdict != sigcheck.ClobberNoOnstack {
		t.Fatalf("want one clobber-no-onstack finding, got %v", cs)
	}
}

func TestOnstackHandlerIsInformationOnly(t *testing.T) {
	cs := sigcheck.Guard(badlib.InstallOnstackHandler)
	if len(cs) != 1 || cs[0].Verdict != sigcheck.ReplacedOnstack {
		t.Fatalf("want one replaced-onstack change, got %v", cs)
	}
	if len(sigcheck.Findings(cs)) != 0 {
		t.Fatal("a handler that keeps SA_ONSTACK must not be a finding")
	}
}

func TestNoChangeIsQuiet(t *testing.T) {
	if cs := sigcheck.Guard(func() { _ = badlib.LeakOK() }); len(cs) != 0 {
		t.Fatalf("control: %v", cs)
	}
}
