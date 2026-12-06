package boundary

// CallbackReport is the result of PanicThroughC.
type CallbackReport struct {
	Recovered bool // the panic reached a recover() in the outer Go frame
	Live      int  // C-side resources still held afterwards
	Words     []string
}

// Callback words.
const (
	PanicRecovered = "panic-recovered" // information: Go unwound through the C frame
	CStateLeaked   = "c-frame-skipped" // finding: C cleanup after the callback never ran
	NoPanic        = "no-panic"        // the call returned normally
)

// Failed reports whether C-side state was left behind.
func (r CallbackReport) Failed() bool {
	for _, w := range r.Words {
		if w == CStateLeaked {
			return true
		}
	}
	return false
}

// PanicThroughC runs call, which must make C call back into Go where the
// callback panics. A panic unwinds the Go frames and skips the C frame in
// between: whatever the C function does after the callback returns (release a
// lock, free a buffer, decrement a counter) never happens. live reports the
// C-side resource count after the call; reset clears it for the next run.
func PanicThroughC(call func(), live func() int, reset func()) (rep CallbackReport) {
	reset()
	func() {
		defer func() {
			if r := recover(); r != nil {
				rep.Recovered = true
			}
		}()
		call()
	}()
	rep.Live = live()
	switch {
	case !rep.Recovered:
		rep.Words = append(rep.Words, NoPanic)
	default:
		rep.Words = append(rep.Words, PanicRecovered)
	}
	if rep.Live > 0 {
		rep.Words = append(rep.Words, CStateLeaked)
	}
	return rep
}

// ReentryFinding is a depth at which a C->Go->C chain gave a wrong answer.
type ReentryFinding struct{ Depth, Got int }

// Reentry calls f(d) for d = 1..max, where f runs a nested C -> Go -> C chain d
// deep and returns the depth it completed. Any other value is reported.
func Reentry(f func(depth int) int, max int) []ReentryFinding {
	var out []ReentryFinding
	for d := 1; d <= max; d++ {
		if got := f(d); got != d {
			out = append(out, ReentryFinding{d, got})
		}
	}
	return out
}
