// Package boundary checks the places where Go and C meet.
//
// Three classes sit there and a coverage-guided fuzzer rarely reaches any of
// them: lengths that no longer fit the C type they are converted to, strings
// whose embedded NUL hides the rest from C, and panics that unwind through C
// frames. Each has an oracle here.
package boundary

import (
	"errors"
	"fmt"
	"syscall"
)

// ErrNoMemory means a virtual buffer of that size could not be mapped on this
// machine. It is not a finding.
var ErrNoMemory = errors.New("boundary: cannot map a buffer of that size")

// VirtualBuf returns an n-byte slice backed by lazily committed anonymous
// memory: untouched pages cost nothing, so a 4 GiB buffer is cheap as long as
// the code under test only looks at its length or first bytes. A function that
// reads the whole buffer will commit it; do not sweep those past what fits.
func VirtualBuf(n uint64) (b []byte, release func(), err error) {
	if n == 0 {
		return []byte{}, func() {}, nil
	}
	if uint64(int(n)) != n {
		return nil, nil, ErrNoMemory
	}
	m, err := syscall.Mmap(-1, 0, int(n), syscall.PROT_READ|syscall.PROT_WRITE, mapFlags)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrNoMemory, err)
	}
	return m, func() { _ = syscall.Munmap(m) }, nil
}

// DefaultLens are the lengths around the widths a conversion goes wrong at.
var DefaultLens = []uint64{
	1<<15 - 1, 1 << 15, 1<<15 + 1,
	1<<16 - 1, 1 << 16, 1<<16 + 1,
	1<<31 - 1, 1 << 31, 1<<31 + 1,
	1<<32 - 1, 1 << 32, 1<<32 + 1,
}

// Size finding words.
const (
	Truncated = "truncated" // C saw a smaller positive length
	Negative  = "negative"  // C saw a negative length
	NotRun    = "not-run"   // no buffer of that size could be mapped
)

// SizeFinding is one length the C side saw wrong. No bytes, only numbers.
type SizeFinding struct {
	Len  uint64
	Seen int64
	Word string
}

// SizeProbe passes b to C and returns the length C saw. It may return an error
// to refuse the input (a checked wrapper): refusal is correct behaviour.
type SizeProbe func(b []byte) (seen int64, err error)

// SizeSweep runs probe on a virtual buffer of every length in lens (nil means
// DefaultLens) and reports each length where C saw something else. Lengths that
// cannot be mapped are reported as NotRun so the gap is visible, not silent.
func SizeSweep(probe SizeProbe, lens []uint64) []SizeFinding {
	if lens == nil {
		lens = DefaultLens
	}
	var out []SizeFinding
	for _, n := range lens {
		b, release, err := VirtualBuf(n)
		if err != nil {
			out = append(out, SizeFinding{Len: n, Word: NotRun})
			continue
		}
		seen, perr := probe(b)
		release()
		if perr != nil || seen == int64(n) {
			continue
		}
		w := Truncated
		if seen < 0 {
			w = Negative
		}
		out = append(out, SizeFinding{Len: n, Seen: seen, Word: w})
	}
	return out
}

// Findings drops NotRun entries.
func Findings(fs []SizeFinding) []SizeFinding {
	var out []SizeFinding
	for _, f := range fs {
		if f.Word != NotRun {
			out = append(out, f)
		}
	}
	return out
}
