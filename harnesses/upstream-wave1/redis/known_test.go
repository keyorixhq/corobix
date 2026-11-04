package rediswave1

import (
	"strings"
	"testing"
)

// Known finding go-redis-1 (registry KFZ-2026-010, reported 2026-11-04): before reading a
// command reply the v9 client drains buffered RESP3 push frames, but stops at pub/sub-style
// event names (message, pmessage, smessage, (p|s)(un)subscribe) and leaves the frame at the
// head of the buffer, so on a normal command connection that frame is read as the reply and
// the real reply (including a server error) is lost.
//
// The generator excludes those names (gen.push) so this target does not rediscover the
// finding on every run. This canary is the other half: it replays the finding against the
// pinned go-redis and goes red when the finding stops reproducing, which is the signal to
// remove the exclusion and update the record. It reads no saved input.

var pubSubNames = []string{"message", "pmessage", "smessage", "subscribe", "unsubscribe",
	"psubscribe", "punsubscribe", "ssubscribe", "sunsubscribe"}

func pushNamed(name string) string { return ">3\r\n" + bulk(name) + bulk("chan") + bulk("x") }

func getOp(t *testing.T) uint8 {
	t.Helper()
	for i, o := range menu {
		if o.verb == "GET" {
			return uint8(i)
		}
	}
	t.Fatal("menu has no GET entry")
	return 0
}

func TestKnownFindingGoRedis1Canary(t *testing.T) {
	op := getOp(t)
	// Control: a push the client consumes itself ahead of the honest reply leaves the honest
	// value intact, so a failure below is about the pub/sub names and not about the stub.
	ctrl := runCaseRaw(op, pushNamed("invalidate")+bulk("v"), false, "")
	if ctrl.opErr != nil || ctrl.got != "v" {
		t.Fatalf("control broken: a handled push ahead of the reply changed the result: val=%v err=%v", ctrl.got, ctrl.opErr)
	}
	for _, name := range []string{"message", "pmessage", "smessage"} {
		res := runCaseRaw(op, pushNamed(name)+bulk("v"), false, "")
		if res.opErr == nil && res.got == "v" {
			t.Fatalf("go-redis-1 (KFZ-2026-010) no longer reproduces at the pinned version for %q: "+
				"drop the pub/sub exclusion in gen.push and update the registry record", name)
		}
	}
}

// The exclusion in gen.push is narrow: it removes exactly the pub/sub names and nothing else.
func TestGoRedis1ExclusionNarrow(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 256; i++ {
		data := make([]byte, 64)
		for j := range data {
			data[j] = byte(i + j)
		}
		g := &gen{data: data}
		s := g.push()
		for _, n := range pubSubNames {
			if strings.Contains(s, "\r\n"+n+"\r\n") {
				t.Fatalf("gen.push emitted the excluded pub/sub name %q", n)
			}
		}
		for _, n := range []string{"invalidate", "MOVING", "MIGRATING", "FAILING_OVER", "x"} {
			if strings.Contains(s, "\r\n"+n+"\r\n") {
				seen[n] = true
			}
		}
	}
	if len(seen) != 5 {
		t.Fatalf("gen.push no longer emits every non-pub/sub name: saw %d of 5", len(seen))
	}
}
