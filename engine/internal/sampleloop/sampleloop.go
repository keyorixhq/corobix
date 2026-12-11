// Package sampleloop is the timer loop of the two samplers: the per-run process
// tree of package run and the host sampler of package telemetry.
package sampleloop

import "time"

// Start calls fn after first and then every interval, from one goroutine. The
// returned function ends the loop and waits for it: after it returns fn is not
// running and will not be called again. It must be called exactly once.
func Start(first, interval time.Duration, fn func()) (stop func()) {
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		timer := time.NewTimer(first)
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case <-timer.C:
				fn()
				timer.Reset(interval)
			}
		}
	}()
	return func() {
		close(done)
		<-finished
	}
}
