// Package conc checks that a cgo function gives the same answers when called
// from many goroutines as when called one at a time.
//
// Fuzzers call the target from a single goroutine, so C libraries with
// non-reentrant global state (a static output buffer, a shared parser state,
// strtok, localtime) look fine. The oracle takes the serial answers as the
// reference and reports every input whose parallel answer differs.
package conc

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// Finding is one input that gave a different answer under concurrency.
type Finding struct {
	Input      int // index into inputs
	Mismatches int
}

// Differential computes the serial answer for every input, then calls the
// function from workers goroutines (each pinned to its own OS thread) rounds
// times each over all inputs, and reports inputs whose parallel answer
// differed at least once. Run the test with -race as well: that covers Go-side
// races. C-side data races need ThreadSanitizer (see sancfg).
func Differential[In any, Out comparable](workers, rounds int, inputs []In, call func(In) Out) []Finding {
	want := make([]Out, len(inputs))
	for i, in := range inputs {
		want[i] = call(in)
	}
	bad := make([]atomic.Int64, len(inputs))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			<-start
			for r := 0; r < rounds; r++ {
				for k := range inputs {
					i := (k + w) % len(inputs) // different order per worker
					if call(inputs[i]) != want[i] {
						bad[i].Add(1)
					}
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	var out []Finding
	for i := range bad {
		if n := bad[i].Load(); n > 0 {
			out = append(out, Finding{Input: i, Mismatches: int(n)})
		}
	}
	return out
}
