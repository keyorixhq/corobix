//go:build race

package dashdiaglibsfuzz

// fuzzGuardTimeoutScale multiplies FuzzGuardTimeout under the race detector,
// which slows execution ~10-20x. Copied from harnesses/libs/fuzzguard_race.go.
const fuzzGuardTimeoutScale = 20
