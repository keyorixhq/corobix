//go:build !purego

package planted

// Sum8 stands in for an assembly fast path: 8 bytes per step. Planted bug: a tail
// of exactly 5 bytes is dropped.
func Sum8(in []byte) uint32 {
	var s uint32
	i := 0
	for ; i+8 <= len(in); i += 8 {
		for j := 0; j < 8; j++ {
			s = s*31 + uint32(in[i+j])
		}
	}
	if len(in)-i == 5 {
		return s
	}
	for ; i < len(in); i++ {
		s = s*31 + uint32(in[i])
	}
	return s
}
