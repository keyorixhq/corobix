package libsextra

import "testing"

// A long program of duplicate ops must not blow the tree up: before the size cap, 40 duplicates of
// the root encoded to ~2^40 bytes (the OOM that killed FuzzPKCS7ParseTreeMutated every slice).
func TestDERMutationSizeIsCapped(t *testing.T) {
	ops := make([]byte, 0, 160)
	for i := 0; i < 80; i++ {
		ops = append(ops, 1, 0) // opcode 1 (duplicate), target index 0
	}
	nodes := mutateDER(parseDER(buildPKCS7SignedDataSeed()), ops)
	var got int
	for _, n := range nodes {
		got += len(n.encode())
	}
	if got > 4*maxDERBytes {
		t.Fatalf("mutated tree encodes to %d bytes, cap is %d", got, maxDERBytes)
	}
}
