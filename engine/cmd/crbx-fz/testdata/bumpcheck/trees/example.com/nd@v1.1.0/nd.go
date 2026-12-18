package nd

func Check(b []byte) bool {
	if len(b) > 0 && b[0] == 'A' {
		return viaA(b)
	}
	return len(b) > 2
}

func viaA(b []byte) bool { return len(b)%2 == 0 }

// Unused is called by no input path of Check; only its text changes.
func Unused(b []byte) int { return len(b) + 1 }
