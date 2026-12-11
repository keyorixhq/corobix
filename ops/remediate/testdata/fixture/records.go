// Package fixture is the module under repair in the remediate tests. Its bug is
// planted on purpose: a length byte larger than the input panics.
package fixture

// Records splits data into length-prefixed records: [n][n bytes]...
// Complete records before a truncated one are kept.
func Records(data []byte) [][]byte {
	var out [][]byte
	for len(data) > 0 {
		n := int(data[0])
		rest := data[1:]
		if n > len(rest) {
			panic("records: length byte exceeds input")
		}
		out = append(out, rest[:min(n, len(rest))])
		data = rest[min(n, len(rest)):]
	}
	return out
}
