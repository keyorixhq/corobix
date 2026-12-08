// Package sigcheck detects C code that changes the process's signal handlers.
//
// The Go runtime installs handlers for most signals, all with SA_ONSTACK. A C
// library that replaces one of them (SIGSEGV above all) without SA_ONSTACK
// breaks nil-pointer panics, preemption and the runtime's own crash reports,
// and the failure shows up far from the cause. The check is a snapshot taken
// before and after the call under test.
package sigcheck

/*
#include <signal.h>
#include <string.h>
#include <stdint.h>

static int snap(int sig, uintptr_t *addr, int *flags) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  if (sigaction(sig, NULL, &sa) != 0) return -1;
  *addr = (sa.sa_flags & SA_SIGINFO) ? (uintptr_t)sa.sa_sigaction : (uintptr_t)sa.sa_handler;
  *flags = sa.sa_flags;
  return 0;
}
static int has_onstack(int flags) { return (flags & SA_ONSTACK) != 0; }
*/
import "C"

import "syscall"

// Handler is one signal's disposition.
type Handler struct {
	Sig     int
	Addr    uintptr
	OnStack bool
}

// Snapshot reads the handlers for signals 1..31.
func Snapshot() []Handler {
	var out []Handler
	for sig := 1; sig < 32; sig++ {
		if sig == int(syscall.SIGKILL) || sig == int(syscall.SIGSTOP) {
			continue
		}
		var addr C.uintptr_t
		var flags C.int
		if C.snap(C.int(sig), &addr, &flags) != 0 {
			continue
		}
		out = append(out, Handler{Sig: sig, Addr: uintptr(addr), OnStack: C.has_onstack(flags) != 0})
	}
	return out
}

// Verdict words.
const (
	ClobberNoOnstack    = "clobber-no-onstack"   // handler replaced and SA_ONSTACK lost: a finding
	SynchronousReplaced = "synchronous-replaced" // SEGV/BUS/FPE/ILL/PIPE replaced, even with SA_ONSTACK: a finding
	ReplacedOnstack     = "replaced-onstack"     // other signal replaced, SA_ONSTACK kept: informational
)

// Change is one differing signal.
type Change struct {
	Sig     int
	Verdict string
}

// Finding reports whether the change is a failure and not just information.
func (c Change) Finding() bool { return c.Verdict != ReplacedOnstack }

func synchronous(sig int) bool {
	switch syscall.Signal(sig) {
	case syscall.SIGSEGV, syscall.SIGBUS, syscall.SIGFPE, syscall.SIGILL, syscall.SIGPIPE:
		return true
	}
	return false
}

// Diff compares two snapshots.
func Diff(before, after []Handler) []Change {
	prev := map[int]Handler{}
	for _, h := range before {
		prev[h.Sig] = h
	}
	var out []Change
	for _, h := range after {
		p, ok := prev[h.Sig]
		if !ok || (p.Addr == h.Addr && p.OnStack == h.OnStack) {
			continue
		}
		switch {
		case !h.OnStack:
			out = append(out, Change{h.Sig, ClobberNoOnstack})
		case synchronous(h.Sig):
			out = append(out, Change{h.Sig, SynchronousReplaced})
		default:
			out = append(out, Change{h.Sig, ReplacedOnstack})
		}
	}
	return out
}

// Guard runs fn and returns the handler changes it caused.
func Guard(fn func()) []Change {
	before := Snapshot()
	fn()
	return Diff(before, Snapshot())
}

// Findings filters the changes that are failures.
func Findings(cs []Change) []Change {
	var out []Change
	for _, c := range cs {
		if c.Finding() {
			out = append(out, c)
		}
	}
	return out
}
