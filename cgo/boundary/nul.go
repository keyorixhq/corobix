package boundary

// NULFinding is one input where the C side and the Go model disagree. It holds
// positions and lengths only, never the string.
type NULFinding struct {
	Seed   int  // index of the seed
	Pos    int  // where the NUL was inserted, -1 for the seed itself
	Insert bool // inserted (true) or replaced a byte (false)
}

// NULDiff feeds every seed, and every variant with a NUL inserted at or
// replacing each position, to both the C-backed function and a Go model of the
// intended semantics, and reports each disagreement. C.CString makes C see the
// string up to the first NUL, so a check done in C can approve text that the
// rest of the program later reads in full.
func NULDiff[T comparable](c, model func(string) T, seeds []string) []NULFinding {
	var out []NULFinding
	for i, s := range seeds {
		if c(s) != model(s) {
			out = append(out, NULFinding{Seed: i, Pos: -1})
		}
		for p := 0; p <= len(s); p++ {
			ins := s[:p] + "\x00" + s[p:]
			if c(ins) != model(ins) {
				out = append(out, NULFinding{Seed: i, Pos: p, Insert: true})
			}
			if p < len(s) {
				rep := s[:p] + "\x00" + s[p+1:]
				if c(rep) != model(rep) {
					out = append(out, NULFinding{Seed: i, Pos: p})
				}
			}
		}
	}
	return out
}
