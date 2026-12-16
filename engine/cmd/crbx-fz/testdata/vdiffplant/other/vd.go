package vd

// Invented two-version fixture. Pinned version. Inputs are chosen by their first byte.
func Check(b []byte) (bool, error) {
	if len(b) == 0 {
		return false, nil
	}
	switch b[0] {
	case 'F':
		var a []int
		_ = a[len(b)] // pinned panics here
	case 'G':
		return true, nil
	case 'H':
		return true, nil
	case 'W':
		return true, nil
	case 'U':
		return true, nil
	}
	return len(b)%2 == 0, nil
}
