package crossimpl

import (
	"os"
	"testing"
)

// rd turns fuzz bytes into a stream of small choices; past the end it
// returns zeros, so every input decodes to something.
type rd struct {
	b []byte
	i int
}

func (r *rd) n(m int) int {
	if r.i >= len(r.b) {
		r.i++
		return 0
	}
	v := int(r.b[r.i])
	r.i++
	return v % m
}
func (r *rd) pick(opts ...string) string { return opts[r.n(len(opts))] }
func (r *rd) yes(num, den int) bool      { return r.n(den) < num }
func (r *rd) done() bool                 { return r.i > len(r.b)+64 }

// waiversOff mirrors the other wave-1 harnesses: WAVE1_NO_WAIVERS=1 shows
// everything, including the understood differences.
func waiversOff() bool { return os.Getenv("WAVE1_NO_WAIVERS") == "1" }

// oracleOrSkip skips (never passes) when the external side is unavailable.
func oracleOrSkip(t testing.TB, err error) bool {
	t.Helper()
	if err != nil {
		t.Skipf("external oracle unavailable: %v", err)
		return false
	}
	return true
}
