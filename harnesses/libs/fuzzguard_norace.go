//go:build !race

package libsfuzz

// Without the race detector the native FuzzGuardTimeout applies unchanged (3s).
const fuzzGuardTimeoutScale = 1
