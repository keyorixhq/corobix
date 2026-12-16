package lib

const debug, on = false, true

// Classify is an invented function: one changed copy of each survivor class lives here.
func Classify(n int, u uint) int {
	if n > 10 {
		if n > 100 {
			return 2
		}
		return 1
	}
	if debug {
		if n < 0 {
			return -1
		}
	}
	if 1 < 2 {
		n++
	}
	if u >= 0 {
		n++
	}
	if 3 < 3 {
		n--
	}
	if on {
		if n > 5 {
			n--
		}
	}
	switch {
	case n < -5:
		return -1
	}
	return n
	if n == 99 {
		return 0
	}
	return 7
}
