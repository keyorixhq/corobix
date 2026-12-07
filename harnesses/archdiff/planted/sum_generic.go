//go:build purego

package planted

// Sum8 is the pure-Go reference.
func Sum8(in []byte) uint32 {
	var s uint32
	for _, b := range in {
		s = s*31 + uint32(b)
	}
	return s
}
