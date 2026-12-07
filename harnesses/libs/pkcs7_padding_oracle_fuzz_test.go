package libsfuzz

import (
	"bytes"
	"fmt"
	"testing"
)

// FuzzPKCS7PaddingOracleCBC empirically checks, across many CBC ciphertext
// shapes (varying algorithm/blocklen, content length, and corruption
// position), that the error-type oracle proven by hand in
// pkcs7_padding_oracle_test.go holds as an INVARIANT, not just for the
// hand-picked examples: valid padding always decrypts to (content, nil);
// padding corrupted anywhere in the pad region OTHER than the terminal
// pad-length-declaring byte always fails with the exact string
// "invalid padding". The pad-length byte itself is deliberately excluded from
// the corruption space here (see comment below) — corrupting it can trigger
// the ALREADY-DISCLOSED negative-slice-index panic from the earlier campaign
// pass (independently re-confirmed via a deterministic PoC test, not this
// fuzz target), and re-discovering that same crash here via arbitrary fuzzing
// would just duplicate an existing finding under a new corpus entry.
//
// Inputs are a small structured recipe (algorithm choice, content length,
// corrupt-or-not, corruption offset within the pad, corruption delta) rather
// than raw bytes fed straight into pkcs7.Parse — arbitrary-bytes parser
// fuzzing of this library already happened in an earlier campaign pass
// (FuzzDigitorusPKCS7BoundedWork and friends); this target is specifically
// about exploring the CBC-malleability/padding-oracle question across many
// controlled ciphertext shapes.
func FuzzPKCS7PaddingOracleCBC(f *testing.F) {
	f.Add(uint8(0), uint8(0), false, uint8(0), uint8(0))
	f.Add(uint8(2), uint8(10), true, uint8(0), uint8(0xFF))
	f.Add(uint8(3), uint8(64), true, uint8(255), uint8(0x01))
	f.Add(uint8(1), uint8(1), true, uint8(3), uint8(0x80))
	f.Add(uint8(0), uint8(0), true, uint8(0), uint8(0x7F))

	f.Fuzz(func(t *testing.T, algoSel, contentLenByte uint8, corrupt bool, offsetByte, delta uint8) {
		algo := cbcAlgorithms[int(algoSel)%len(cbcAlgorithms)]
		contentLen := int(contentLenByte) % 200
		content := bytes.Repeat([]byte{0xAB}, contentLen)

		var der, key []byte
		var iv, ct []byte
		var buildErr error
		FuzzGuard(t.Fatalf, fmt.Sprintf("%s.buildCBCMessage", algo.name), func() {
			der, key, iv, ct, buildErr = buildCBCMessage(algo, content)
		})
		if buildErr != nil {
			t.Fatalf("%s: build: %v", algo.name, buildErr)
		}

		// Determine padlen the same way pkcs7PadRaw does, so we know which
		// positions within the final block are pad bytes.
		padlen := algo.blockSize - (contentLen % algo.blockSize)
		if padlen == 0 {
			padlen = algo.blockSize
		}

		expectInvalid := false
		if corrupt && padlen > 1 {
			// Restrict the corruption offset to [blockSize-padlen, blockSize-2]
			// — i.e. somewhere in the pad but NEVER the terminal byte
			// (blockSize-1), which declares padlen itself and is out of scope
			// here (see doc comment).
			span := padlen - 1 // number of eligible non-terminal pad positions
			offset := int(offsetByte) % span
			corruptPos := algo.blockSize - 2 - offset
			if corruptPos < 0 || corruptPos >= algo.blockSize-1 {
				t.Fatalf("%s: internal test bug: corruptPos=%d out of range for blockSize=%d padlen=%d", algo.name, corruptPos, algo.blockSize, padlen)
			}
			iv, ct = corruptLastBlockByte(iv, ct, algo.blockSize, corruptPos, delta)
			var err error
			der, err = buildEncryptedDataDER(algo.oid, iv, ct)
			if err != nil {
				t.Fatalf("%s: rebuild corrupted DER: %v", algo.name, err)
			}
			expectInvalid = true
		}

		var got []byte
		var decErr error
		var paniced bool
		var panicVal any
		FuzzGuard(t.Fatalf, fmt.Sprintf("%s.decryptDER", algo.name), func() {
			defer func() {
				if r := recover(); r != nil {
					paniced = true
					panicVal = r
				}
			}()
			got, decErr = decryptDER(der, key)
		})

		if paniced {
			// Should be unreachable: this fuzz target never corrupts the
			// pad-length-declaring byte. A panic here would be a NEW,
			// different defect from the already-known one and is worth
			// surfacing distinctly rather than silently swallowing.
			t.Fatalf("%s: unexpected panic (corruptPos never targets the pad-length byte in this target): %v", algo.name, panicVal)
		}

		if !expectInvalid {
			if decErr != nil {
				t.Fatalf("%s contentLen=%d: valid padding must decrypt cleanly, got error: %v", algo.name, contentLen, decErr)
			}
			if !bytes.Equal(got, content) {
				t.Fatalf("%s contentLen=%d: content mismatch: got %x want %x", algo.name, contentLen, got, content)
			}
			return
		}

		if decErr == nil {
			t.Fatalf("%s contentLen=%d padlen=%d: corrupted padding decrypted with no error", algo.name, contentLen, padlen)
		}
		if decErr.Error() != "invalid padding" {
			t.Fatalf("%s contentLen=%d padlen=%d: expected exact error %q, got %q", algo.name, contentLen, padlen, "invalid padding", decErr.Error())
		}
	})
}
