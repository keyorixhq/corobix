// probing_version_pin_test.go keeps github.com/prometheus-community/pro-bing
// v0.9.1 (the exact version dashdiag pins in its own go.mod) as a REAL,
// machine-checked dependency of this module rather than a bare comment --
// per this campaign's own "prefer the machine-checked over the asserted"
// rule. The rest of this module fuzzes golang.org/x/net/icmp.ParseMessage
// directly (pro-bing's processPacket is unexported and can't be called from
// outside the probing package -- see fuzz_probing_test.go's doc comment),
// so nothing else here imports pro-bing. This test instead derives the two
// fixed receive-buffer-length constants the other fuzz targets hardcode
// (defaultBufLen, darwinUnprivBufLen) from pro-bing's ACTUAL exported
// default (probing.New(...).Size), so a future pro-bing release that changes
// that default breaks this test loudly instead of silently invalidating the
// "this is the realistic fixed-length shape" claim in the other fuzz
// targets' doc comments.
package dashdiaglibsfuzz

import (
	"testing"

	probing "github.com/prometheus-community/pro-bing"
)

func TestPingerDefaultSizeMatchesFuzzedBufferLength(t *testing.T) {
	p := probing.New("192.0.2.1") // TEST-NET-1 (RFC 5737) -- never resolved/dialed, New() does no I/O
	if p.Size != 24 {
		t.Fatalf("probing.New(...).Size = %d, want 24 (timeSliceLength(8)+trackerLength(16)); "+
			"if pro-bing changed this default, defaultBufLen/darwinUnprivBufLen in "+
			"fuzz_probing_test.go (Size+8, Size+8+20) need to be updated to match",
			p.Size)
	}
	gotDefaultBufLen := p.Size + 8
	if gotDefaultBufLen != defaultBufLen {
		t.Fatalf("Pinger.Size(%d)+8 = %d, want defaultBufLen = %d", p.Size, gotDefaultBufLen, defaultBufLen)
	}
	gotDarwinUnprivBufLen := p.Size + 8 + 20
	if gotDarwinUnprivBufLen != darwinUnprivBufLen {
		t.Fatalf("Pinger.Size(%d)+8+20 = %d, want darwinUnprivBufLen = %d", p.Size, gotDarwinUnprivBufLen, darwinUnprivBufLen)
	}
}
