// Package synth is a tiny synthetic package used only to unit-test the
// plateau-seeds tools. Its coverage profile (synth.cover) was produced by
// running synth_test.go, which deliberately leaves some branches uncovered.
package synth

// Decode classifies a short byte message.
func Decode(data []byte) string {
	if len(data) < 2 {
		return "short"
	}
	if data[0] != 0x7f {
		return "no-magic"
	}
	switch data[1] {
	case 1:
		return "one"
	case 2, 3:
		return "two-or-three"
	default:
		if len(data) > 8 && data[2] == 0xff {
			return "long-ff"
		}
	}
	for i := 2; i < len(data) && data[i] != 0; i++ {
		if data[i] == 0x80 {
			return "high"
		}
	}
	return "other"
}

// Checked rejects a bad checksum and then does work that is never reached by
// the tests, so everything after the early return is uncovered.
func Checked(sum byte, n int) int {
	if sum != 0x2a {
		return -1
	}
	total := 0
	for j := 0; j < n; j++ {
		total += j
	}
	return total
}

// Unused is never called, so it has no covered block at all.
func Unused(x int) int {
	if x > 0 {
		return x
	}
	return -x
}
