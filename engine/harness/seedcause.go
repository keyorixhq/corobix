package harness

import (
	"regexp"
	"strings"
)

// Who a failing starting input points at. A seed that already fails on the
// untouched target makes every run red for the wrong reason, so the first
// question is whose fault it is: the harness (it blocks, or it breaks in its
// own code) or the target (a panic inside it, a candidate finding).
const (
	CauseTimeout    = "timeout"        // the call did not return: nearly always a harness argument that blocks (a pipe, a channel)
	CauseTargetSpin = "target-timeout" // the call does not return and its goroutine is running inside the target (an infinite loop on a starting input): a candidate finding
	CauseHarness    = "harness"        // the first frame outside the runtime is generated harness code
	CauseTarget     = "target"         // the first frame outside the runtime and the guard is the target's code
	CauseOracle     = "oracle"         // a check of the harness fired on the starting input (round trip, cost, memory): a candidate finding
	CauseUnknown    = "unknown"
)

var frameRe = regexp.MustCompile(`^\s+(/\S+\.go):(\d+)`)

// SeedCause reads the output of a failed seed run and says whose fault the
// failure looks like, with the place when there is one ("file.go:LINE").
func SeedCause(out string) (cause, where string) {
	if strings.Contains(out, "crbx-fz: timeout") || strings.Contains(out, "all goroutines are asleep") {
		if where, ok := spinningInTarget(out); ok {
			return CauseTargetSpin, where
		}
		return CauseTimeout, ""
	}
	if strings.Contains(out, "panic: crbx-fz:") {
		return CauseOracle, ""
	}
	i := strings.Index(out, "goroutine ")
	if i < 0 {
		return CauseUnknown, ""
	}
	for _, line := range strings.Split(out[i:], "\n") {
		m := frameRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		path := m[1]
		switch {
		case strings.Contains(path, "/src/runtime/"), strings.Contains(path, "/src/testing/"), strings.Contains(path, "/src/reflect/"):
			continue
		case strings.Contains(path, "/.crbx-fz/harness/crbxfz_"), strings.Contains(path, "/.crbx-fz/harness/") && strings.HasSuffix(path, "_guard_test.go"):
			continue // the guard around the call, not the call
		}
		short := path
		if j := strings.LastIndex(path, "/"); j >= 0 {
			short = path[j+1:]
		}
		where = short + ":" + m[2]
		if strings.Contains(path, "/.crbx-fz/harness/") {
			return CauseHarness, where
		}
		return CauseTarget, where
	}
	return CauseUnknown, ""
}

// seedNote is the status note of a seed-crash: the cause first, then the text.
func seedNote(cause, where, text string) string {
	switch cause {
	case CauseTimeout:
		return "a starting input already fails (timeout: the call does not return, check the harness arguments for something that blocks): " + text
	case CauseOracle:
		return "a starting input already fails (a check of the harness fired on it, a candidate finding to confirm by hand): " + text
	case CauseHarness:
		return "a starting input already fails (harness defect: it breaks in generated code at " + where + "): " + text
	case CauseTargetSpin:
		return "a starting input already makes the call spin inside the target at " + where + " (an infinite loop on documented input, a candidate finding; it is not found by fuzzing): " + text
	case CauseTarget:
		return "a starting input already fails (inside the target at " + where + ", a candidate finding on documented input): " + text
	}
	return "a starting input already fails: " + text
}

var (
	goroutineRe = regexp.MustCompile(`^goroutine \d+ \[([^\]]*)\]:`)
	goRootSrcRe = regexp.MustCompile(`/(libexec|go)/src/`)
)

// spinningInTarget looks at the goroutine that runs the call under the guard
// (the one with the guard's call frame) after a timeout. When it is runnable or
// running (not blocked on a channel, a pipe or a lock) and the first frame
// outside the Go tree and the guard is the target's code, the call is spinning
// in the target: an infinite loop on the starting input. A blocked goroutine
// stays a "timeout" (the harness argument may be what blocks).
func spinningInTarget(out string) (where string, ok bool) {
	for _, block := range strings.Split(out, "\n\n") {
		block = strings.TrimLeft(block, "\n")
		lines := strings.Split(block, "\n")
		m := goroutineRe.FindStringSubmatch(lines[0])
		if m == nil || !strings.Contains(block, "crbxfzCall.func2") {
			continue
		}
		if st := m[1]; !strings.HasPrefix(st, "runnable") && !strings.HasPrefix(st, "running") {
			return "", false
		}
		for _, line := range lines[1:] {
			fm := frameRe.FindStringSubmatch(line)
			if fm == nil {
				continue
			}
			path := fm[1]
			if goRootSrcRe.MatchString(path) || strings.Contains(path, "/.crbx-fz/harness/") {
				if strings.Contains(path, "/.crbx-fz/harness/") {
					return "", false // the first user frame is generated code
				}
				continue
			}
			short := path
			if j := strings.LastIndex(path, "/"); j >= 0 {
				short = path[j+1:]
			}
			return short + ":" + fm[2], true
		}
	}
	return "", false
}
