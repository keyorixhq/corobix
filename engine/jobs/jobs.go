// Package jobs holds the scheduling rules of `--jobs N`: how many units (changed copies of
// health, targets of quick) run at the same time, how much of the CPU each one may use, and
// a small pool that starts them in order and drains on cancellation.
package jobs

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
)

// Max is the largest --jobs value.
const Max = 16

// DefaultParallel is the -parallel of one fuzz process when --jobs is 1 and the user gave
// none: what the engine always used.
const DefaultParallel = 2

// Validate rejects a --jobs outside 1..Max.
func Validate(n int) error {
	if n < 1 || n > Max {
		return fmt.Errorf("--jobs %d: must be between 1 and %d", n, Max)
	}
	return nil
}

// Parallel is the -parallel of every fuzz process when jobs of them run at once on cpus CPUs.
// explicit is the value the user passed (0 = none). The result is never above what the CPUs
// allow unless the user asked for it; warn is then set. With one job and no explicit value the
// result is DefaultParallel, so a plain run is unchanged.
func Parallel(jobs, cpus, explicit int) (parallel int, warn string) {
	if cpus < 1 {
		cpus = 1
	}
	if explicit > 0 {
		if jobs*explicit > cpus {
			warn = fmt.Sprintf("--jobs %d x --parallel %d = %d workers on %d CPUs: the copies will compete for CPU", jobs, explicit, jobs*explicit, cpus)
		}
		return explicit, warn
	}
	if jobs <= 1 {
		return DefaultParallel, ""
	}
	p := cpus / jobs
	if p < 1 {
		p = 1
	}
	return p, ""
}

// Pool calls run(i, slot) for i in 0..count-1 with at most n calls active at once. Indexes
// are handed out in increasing order. slot is in 0..n-1 and no two active calls share one, so
// a caller can keep one private directory per slot. When ctx is done no further index is
// started; the running calls are waited for. It returns the number of indexes that were
// started (all of 0..started-1 have finished when it returns). A panic in run is re-raised
// in the caller after the running calls have finished.
func Pool(ctx context.Context, n, count int, run func(i, slot int)) (started int) {
	if n < 1 {
		n = 1
	}
	if n > count {
		n = count
	}
	free := make(chan int, n)
	for s := 0; s < n; s++ {
		free <- s
	}
	var wg sync.WaitGroup
	var pmu sync.Mutex
	var panicked any
	var didPanic atomic.Bool
	finish := func() int {
		wg.Wait()
		if didPanic.Load() {
			panic(panicked) // on the caller's goroutine, so its deferred cleanup and recover work
		}
		return started
	}
	for i := 0; i < count; i++ {
		var slot int
		select {
		case <-ctx.Done():
			return finish()
		case slot = <-free:
		}
		if ctx.Err() != nil || didPanic.Load() { // both were ready: the cancellation wins
			return finish()
		}
		started++
		wg.Add(1)
		go func(i, slot int) {
			defer wg.Done()
			defer func() { free <- slot }()
			defer func() {
				if r := recover(); r != nil {
					pmu.Lock()
					if !didPanic.Load() {
						panicked = r
					}
					didPanic.Store(true)
					pmu.Unlock()
				}
			}()
			run(i, slot)
		}(i, slot)
	}
	return finish()
}
