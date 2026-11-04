//go:build race

package fuzzguard

// fuzzGuardTimeoutScale multiplies FuzzGuardTimeout when built with the race
// detector. -race instruments every memory access and slows execution
// ~10-20x, so a normal input can exceed the native 3s budget purely from
// detector overhead. Scaling the budget up avoids that false "hang" while
// still catching a genuine hang (which exceeds even the scaled budget).
const fuzzGuardTimeoutScale = 20
