package fixture

import "testing"

func FuzzRecords(f *testing.F) {
	f.Add([]byte("\x02ab\x01c"))
	f.Fuzz(func(t *testing.T, data []byte) {
		Records(data)
	})
}
