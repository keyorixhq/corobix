package rediswave1

import "testing"

// TestRESP3StubCalibration proves the stub drives the real client through a
// RESP3 handshake and that each oracle can fire:
//
//   - green: for every menu entry with an honest builder, the honest frame
//     round-trips to the expected typed value, and ECHO afterwards returns
//     the sentinel (no desync on a clean exchange);
//   - red-capable DESYNC: a stub that slips a stray frame in ahead of the
//     ECHO reply (sent only after ECHO arrives, so go-redis's own
//     "conn has unread data" pool check cannot see it — that check DOES
//     catch a second frame sent eagerly with the first reply, observed
//     while writing this test) makes ECHO return the stray frame, proving
//     the DESYNC check observes a misattributed reply when one happens;
//   - red-capable VALUE: the honest INCR value compared against a different
//     expected value is reported unequal by normalize/DeepEqual.
func TestRESP3StubCalibration(t *testing.T) {
	for i, o := range menu {
		if o.honest == nil {
			continue
		}
		res := runCase(uint8(i), 1, []byte{3, 7, 1, 2, 3, 4, 5, 6, 7, 8})
		if res.opErr != nil {
			t.Fatalf("%s: honest frame rejected: %v", o.verb, res.opErr)
		}
		if !deepEqualNorm(res.got, res.want) {
			t.Fatalf("%s: honest value mismatch", o.verb)
		}
		if res.echoErr != nil || res.echo != sentinel || res.echo2Err != nil || res.echo2 != sentinel2 {
			t.Fatalf("%s: follow-up ECHOs after a clean exchange: err=%v/%v own=%v/%v", o.verb,
				res.echoErr, res.echo2Err, res.echo == sentinel, res.echo2 == sentinel2)
		}
	}

	// DESYNC red: a stray bulk string ahead of the ECHO reply.
	stray := runCaseRaw(0, ":5\r\n", false, bulk("stray"))
	if stray.echoErr != nil || stray.echo == sentinel {
		t.Fatalf("DESYNC oracle blind: echo=%q err=%v (expected the stray frame)", stray.echo, stray.echoErr)
	}
	// AFTER-ERROR red: the command under test fails (-ERR), then a stray
	// frame precedes the first follow-up's reply. The follow-up must show
	// as not-its-own while opErr is set, i.e. the AFTER-ERROR branch fires.
	afterErr := runCaseRaw(0, "-ERR stub failure\r\n", false, bulk("stray"))
	if afterErr.opErr == nil {
		t.Fatal("AFTER-ERROR calibration: command under test should have failed")
	}
	if afterErr.echoErr != nil || afterErr.echo == sentinel {
		t.Fatalf("AFTER-ERROR oracle blind: follow-up err=%v own=%v", afterErr.echoErr, afterErr.echo == sentinel)
	}
	// and with no stray, the follow-ups after an error are clean (green)
	clean := runCaseRaw(0, "-ERR stub failure\r\n", false, "")
	if clean.echo != sentinel || clean.echo2 != sentinel2 {
		t.Fatal("follow-ups after a plain -ERR should get their own replies")
	}

	// and the eager two-frame variant is caught by go-redis itself
	eager := runCaseRaw(0, ":5\r\n"+bulk("stray"), false, "")
	if eager.echoErr == nil && eager.echo != sentinel {
		t.Fatalf("go-redis no longer drops a conn with unread data: echo mismatch")
	}

	if deepEqualNorm(int64(5), int64(6)) {
		t.Fatal("VALUE comparison blind")
	}
}
