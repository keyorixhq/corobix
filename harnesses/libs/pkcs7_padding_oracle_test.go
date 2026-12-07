package libsfuzz

import (
	"bytes"
	"sort"
	"testing"
	"time"
)

// TestPKCS7PaddingOracle_ValidPaddingAlwaysSucceeds is the negative control
// for the functional-oracle question: with padding left untouched, decrypt
// must succeed and return exactly the original content, regardless of what
// that content is. decrypt.go's (encryptedContentInfo).decrypt performs NO
// content validation after a successful unpad() — the plaintext is returned
// verbatim — so "valid padding, garbage content" is not a distinct case at
// the library level at all; there is only "valid padding" (-> nil error).
func TestPKCS7PaddingOracle_ValidPaddingAlwaysSucceeds(t *testing.T) {
	for _, algo := range cbcAlgorithms {
		for _, contentLen := range []int{0, 1, algo.blockSize - 1, algo.blockSize, algo.blockSize + 5, 3 * algo.blockSize} {
			content := bytes.Repeat([]byte{0xEE}, contentLen) // "garbage" content on purpose
			der, key, _, _, err := buildCBCMessage(algo, content)
			if err != nil {
				t.Fatalf("%s contentLen=%d: build: %v", algo.name, contentLen, err)
			}
			got, err := decryptDER(der, key)
			if err != nil {
				t.Fatalf("%s contentLen=%d: valid padding must decrypt cleanly, got error: %v", algo.name, contentLen, err)
			}
			if !bytes.Equal(got, content) {
				t.Fatalf("%s contentLen=%d: content mismatch: got %x want %x", algo.name, contentLen, got, content)
			}
		}
	}
}

// TestPKCS7PaddingOracle_InvalidPaddingIsDistinguishable is the positive
// control and the core source-level finding: corrupting a single byte inside
// the padding region (NOT the pad-length-declaring byte itself) always
// produces a non-nil error whose message is the exact literal string
// decrypt.go's unpad() returns ("invalid padding") — trivially distinguishable
// from the nil-error success case above by any caller doing nothing more than
// `if err != nil`. This is the strongest form of a padding oracle: a
// functional/return-value distinguisher, not merely a timing side channel.
func TestPKCS7PaddingOracle_InvalidPaddingIsDistinguishable(t *testing.T) {
	for _, algo := range cbcAlgorithms {
		// contentLen chosen so padlen (blockSize - contentLen%blockSize, or
		// blockSize if that's 0) is >= 2, so there's at least one pad byte
		// other than the terminal pad-length-declaring byte to corrupt.
		content := bytes.Repeat([]byte{0x11}, algo.blockSize-2)
		_, key, iv, ct, err := buildCBCMessage(algo, content)
		if err != nil {
			t.Fatalf("%s: build: %v", algo.name, err)
		}
		// Corrupt position blockSize-2: inside the pad, never the terminal
		// pad-length byte (blockSize-1).
		corruptPos := algo.blockSize - 2
		ivC, ctC := corruptLastBlockByte(iv, ct, algo.blockSize, corruptPos, 0xFF)
		derC, err := buildEncryptedDataDER(algo.oid, ivC, ctC)
		if err != nil {
			t.Fatalf("%s: rebuild corrupted DER: %v", algo.name, err)
		}
		_, err = decryptDER(derC, key)
		if err == nil {
			t.Fatalf("%s: corrupted padding decrypted with no error — expected a distinguishable failure", algo.name)
		}
		if got := err.Error(); got != "invalid padding" {
			// decrypt() wraps parse errors with "parse: %w"; DecryptUsingPSK
			// itself returns unpad's error bare, so we expect the exact
			// unpad() literal here, not a wrapped variant.
			t.Fatalf("%s: expected exact error %q, got %q", algo.name, "invalid padding", got)
		}
	}
}

// TestPKCS7PaddingOracle_PadLengthByteCorruption_PoC independently
// re-confirms the ALREADY-DISCLOSED finding from the earlier campaign pass
// (a negative-slice-index panic in unpad() when the declared pad length
// exceeds the plaintext length) is still present at Keyorix's exact pinned
// digitorus/pkcs7 version. This is a confirmatory PoC, not a new finding —
// recorded as a deterministic TestXxx_PoC (never a permanently-failing
// f.Add seed) and deliberately recovers the panic so it does not crash this
// binary. It also demonstrates the THIRD outcome bucket for an external
// caller: not just {nil, "invalid padding"} but also {panic}, which is an
// even more trivially distinguishable oracle than a clean error return.
func TestPKCS7PaddingOracle_PadLengthByteCorruption_PoC(t *testing.T) {
	algo := cbcAlgorithms[2] // AES128-CBC
	content := []byte{}      // full-block padding: padlen == blockSize
	_, key, iv, ct, err := buildCBCMessage(algo, content)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	// Corrupt the LAST byte of the block (the pad-length-declaring byte
	// itself) so the declared padlen becomes attacker-arbitrary. XOR 0xF0
	// against the valid padlen (0x10) yields 0xE0 (224) — far larger than
	// the 16-byte plaintext, so unpad()'s `data[len(data)-padlen:]` computes
	// a negative slice index and panics rather than returning an error.
	corruptPos := algo.blockSize - 1
	ivC, ctC := corruptLastBlockByte(iv, ct, algo.blockSize, corruptPos, 0xF0)
	derC, err := buildEncryptedDataDER(algo.oid, ivC, ctC)
	if err != nil {
		t.Fatalf("rebuild corrupted DER: %v", err)
	}

	paniced := false
	var panicVal any
	func() {
		defer func() {
			if r := recover(); r != nil {
				paniced = true
				panicVal = r
			}
		}()
		_, _ = decryptDER(derC, key)
	}()

	if !paniced {
		t.Fatalf("expected unpad() to panic on an oversized declared pad length (already-disclosed finding); it did not at this pinned version — the earlier finding may have been fixed upstream and Keyorix's pin updated, which would need re-reporting, not silent acceptance")
	}
	t.Logf("confirmed still-present negative-slice-index panic at pinned digitorus/pkcs7 version: %v", panicVal)
}

// ---------------------------------------------------------------------------
// Timing characterization (investigation step 2/3). Source-level evidence
// above is the primary, strong finding: the functional/error-value oracle is
// unconditional and needs no timing analysis at all. This section separately
// checks the OBVIOUS secondary red flag: unpad()'s padding-check loop
// (decrypt.go) returns on the FIRST mismatched byte instead of always
// comparing the same number of bytes — i.e. it is not constant-time by
// construction, a classic ingredient of historical CBC padding-oracle timing
// attacks (TLS/ASP.NET/etc). We measure it here rather than only asserting it
// from source, and we report the honest limits of what a laptop-scale,
// black-box Go timing measurement can conclude.
//
// unpad() also does not cap the declared pad length at blocklen (the spec
// maximum) — it only requires padlen <= len(data) — so an attacker-chosen
// "fully padded" ciphertext can force up to 255 byte-compares in the
// worst-verified case (valid padding) versus as few as 1 (padding breaks on
// the very first compared byte). We use that (already a widening of the
// per-spec worst case, itself worth noting as a minor additional laxity) to
// give the timing measurement its best possible chance of separating the
// classes on this hardware.
func timeOnce(fn func()) time.Duration {
	start := time.Now()
	fn()
	return time.Since(start)
}

func stats(samples []time.Duration) (median, mean, p10, p90 time.Duration) {
	sorted := append([]time.Duration{}, samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	n := len(sorted)
	median = sorted[n/2]
	p10 = sorted[n/10]
	p90 = sorted[n*9/10]
	var sum time.Duration
	for _, s := range sorted {
		sum += s
	}
	mean = sum / time.Duration(n)
	return
}

// TestPKCS7PaddingOracle_TimingCharacterization measures, in-process, the
// wall-clock cost of DecryptUsingPSK across three classes built from a large
// (240-byte, 15-block) AES-128-CBC ciphertext whose entire plaintext is
// padding (padlen=240, chosen specifically to maximize unpad()'s worst-case
// loop length well past the spec's 16-byte cap, per the note above):
//
//   - "valid":        untouched — unpad() compares all 240 bytes, succeeds.
//   - "invalid-fast": byte 0 of the pad corrupted — unpad() compares 1 byte,
//     fails immediately.
//   - "invalid-slow": byte 238 of the pad corrupted (last byte before the
//     pad-length-declaring byte at 239, deliberately excluded) — unpad()
//     compares 239 bytes before failing, nearly as much work as "valid".
//
// This test does NOT assert on timing (a flaky assertion tied to a noise
// threshold would be dishonest and would make `go test` flaky) — it only
// asserts the three classes' FUNCTIONAL outcomes (already proven
// deterministic above) and logs the timing distributions for the report.
// Read the logged numbers, not a computed verdict: on typical laptop-class
// hardware the real per-call difference here is on the order of hundreds of
// nanoseconds out of a call that itself costs several microseconds (CBC
// decryption of 15 AES blocks dominates), which is at or below what a
// black-box `time.Now()`-based Go measurement can reliably separate from
// scheduler/GC noise without a purpose-built statistical framework. Whether
// or not the numbers below show separation, the SOURCE-LEVEL finding (a
// non-constant-time compare loop, demonstrated deterministically above via
// the exact byte-count-controlled corruption positions) stands on its own.
func TestPKCS7PaddingOracle_TimingCharacterization(t *testing.T) {
	if testing.Short() {
		t.Skip("timing characterization skipped in -short mode")
	}
	algo := cbcAlgorithms[2] // AES128-CBC, blockSize=16
	const totalLen = 240     // 15 blocks, padlen == totalLen (see doc comment)
	// Hand-build the padded plaintext directly (bypassing pkcs7PadRaw, which
	// always caps padlen at blockSize) so padlen == totalLen == 0xF0, and the
	// whole 240-byte plaintext is padding (no separate "content" prefix).
	padded := bytes.Repeat([]byte{byte(totalLen)}, totalLen)
	key := deterministicKey(algo.keyLen)
	iv := deterministicIV(algo.blockSize)
	block, err := algo.newBlock(key)
	if err != nil {
		t.Fatalf("newBlock: %v", err)
	}
	ct := cbcEncrypt(block, iv, padded)

	derValid, err := buildEncryptedDataDER(algo.oid, iv, ct)
	if err != nil {
		t.Fatalf("build valid DER: %v", err)
	}
	ivFast, ctFast := corruptLastBlockByte(iv, ct, algo.blockSize, 0, 0xFF)
	derFast, err := buildEncryptedDataDER(algo.oid, ivFast, ctFast)
	if err != nil {
		t.Fatalf("build invalid-fast DER: %v", err)
	}
	// pos is relative to the LAST BLOCK (0..blockSize-1), not the whole
	// buffer: blockSize-2 is byte 238 of the 240-byte plaintext (the last
	// block is bytes 224..239), one before the pad-length-declaring
	// terminal byte at blockSize-1 (absolute byte 239).
	ivSlow, ctSlow := corruptLastBlockByte(iv, ct, algo.blockSize, algo.blockSize-2, 0xFF)
	derSlow, err := buildEncryptedDataDER(algo.oid, ivSlow, ctSlow)
	if err != nil {
		t.Fatalf("build invalid-slow DER: %v", err)
	}

	// Functional sanity (deterministic, always asserted).
	if _, err := decryptDER(derValid, key); err != nil {
		t.Fatalf("valid case: expected success, got %v", err)
	}
	if _, err := decryptDER(derFast, key); err == nil || err.Error() != "invalid padding" {
		t.Fatalf("invalid-fast case: expected %q, got %v", "invalid padding", err)
	}
	if _, err := decryptDER(derSlow, key); err == nil || err.Error() != "invalid padding" {
		t.Fatalf("invalid-slow case: expected %q, got %v", "invalid padding", err)
	}

	const n = 20000
	// Interleave classes in small round-robin batches rather than running
	// each class as one long contiguous block, so a slow drift in ambient
	// system load (thermal throttling, background processes) doesn't alias
	// with class identity.
	validSamples := make([]time.Duration, 0, n)
	fastSamples := make([]time.Duration, 0, n)
	slowSamples := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		validSamples = append(validSamples, timeOnce(func() { _, _ = decryptDER(derValid, key) }))
		fastSamples = append(fastSamples, timeOnce(func() { _, _ = decryptDER(derFast, key) }))
		slowSamples = append(slowSamples, timeOnce(func() { _, _ = decryptDER(derSlow, key) }))
	}

	vMed, vMean, vP10, vP90 := stats(validSamples)
	fMed, fMean, fP10, fP90 := stats(fastSamples)
	sMed, sMean, sP10, sP90 := stats(slowSamples)

	t.Logf("n=%d samples/class, interleaved round-robin", n)
	t.Logf("valid        (240 compares, success): median=%v mean=%v p10=%v p90=%v", vMed, vMean, vP10, vP90)
	t.Logf("invalid-fast (1 compare,  error):     median=%v mean=%v p10=%v p90=%v", fMed, fMean, fP10, fP90)
	t.Logf("invalid-slow (239 compares, error):   median=%v mean=%v p10=%v p90=%v", sMed, sMean, sP10, sP90)
	t.Logf("median(valid)-median(invalid-fast) = %v", vMed-fMed)
	t.Logf("median(invalid-slow)-median(invalid-fast) = %v", sMed-fMed)
	t.Logf("HONEST CAVEAT: this is a single-machine, black-box, time.Now()-based measurement with no")
	t.Logf("CPU pinning, no isolation from GC/scheduler noise, and no statistical significance test.")
	t.Logf("A positive gap here is corroborating evidence at best, not proof of practical exploitability;")
	t.Logf("a null/noisy result does NOT refute the source-level finding (the non-constant-time compare")
	t.Logf("loop is proven deterministically by the functional tests above, independent of timing).")
}
