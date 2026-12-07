// Allocation-size disproportion companion to FuzzRedisDeclaredCountNoPanic /
// FuzzRedisBoundedMismatchNoPanic (redis_fuzz_test.go, PR #19, branch
// libs-redis-declared-count-panic-fuzz). That pass confirmed a CRASH: a
// declared count in the "guaranteed mem>maxAlloc / MulUintptr-overflow zone"
// panics the client instantly with "makeslice: len out of range"
// (deriveSafeCount's own doc comment names this the only alternative to a
// small, always-safe bucket, and explicitly calls the range between them
// "genuinely dangerous... intentionally never reachable from any raw input"
// in that harness).
//
// This file targets exactly that excluded middle range: declared counts
// large enough to demand a real, meaningful allocation, but nowhere near the
// runtime's own rejection ceiling. See redis-review-notes.md (this pass's
// findings appended there) for the full boundary derivation; summary:
//
//   - go-redis's own replyLen (internal/proto/reader.go:837-855, v9.22.0)
//     enforces exactly one check: n < -1 is rejected. There is no upper
//     bound anywhere in go-redis's own code.
//   - The ONLY thing that ever rejects an oversized declared count is Go's
//     runtime, in runtime.makeslice (runtime/slice.go:102-118): a request is
//     rejected only if math.MulUintptr(elemSize, n) overflows a uintptr OR
//     exceeds runtime.maxAlloc.
//   - maxAlloc (runtime/malloc.go:215-220) is 1<<heapAddrBits, and
//     heapAddrBits is 48 on every 64-bit, non-iOS platform — i.e. every real
//     keyorix deployment target (linux/amd64, linux/arm64, darwin/arm64,
//     ...). maxAlloc == 1<<48 == 256 TiB. That is the actual boundary — not
//     the "hundreds of MB to a few GB" this investigation started from. It
//     is enormous: a declared count needs to imply a quarter-petabyte
//     allocation before the runtime itself intervenes. Everything below
//     that, no matter how disproportionate to the bytes actually on the
//     wire, is a real mallocgc attempt.
//
// Measurement technique mirrors internal/core's FuzzDigitorusPKCS7BoundedWork
// (keyorix, built after the digitorus/pkcs7 memory-amplification advisory): runtime.MemStats.TotalAlloc delta around the
// call, checked against a generous fixed-floor-plus-per-real-byte envelope.
// Unlike that target (which is green today because the underlying pkcs7
// amplification is fixed upstream), THIS property is expected to fail
// organically during fuzzing, because the underlying go-redis gap is real
// and unpatched — recorded honestly rather than pre-seeded with a
// guaranteed failure, per this campaign's convention (redis_fuzz_test.go's
// own note on the sibling panic finding: a failing seed halts corpus replay
// before mutation ever starts).
package libsfuzz

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"github.com/redis/go-redis/v9"
)

// interfaceSize is the real per-element backing-array cost readSlice's
// make([]interface{}, n) pays for RespArray/RespSet/RespPush (16 bytes on
// every 64-bit platform: a 2-word interface header, type pointer + data
// pointer) — exactly what runtime.makeslice's own
// math.MulUintptr(et.Size_, uintptr(n)) computes internally.
const interfaceSize = uint64(unsafe.Sizeof(interface{}(nil)))

// goRuntimeMaxAlloc mirrors runtime.maxAlloc (runtime/malloc.go:215-220) on
// every 64-bit, non-iOS platform: 1<<48 == 256 TiB. This is the real ceiling
// go-redis's declared-count path runs into; nothing in go-redis itself
// imposes anything tighter.
const goRuntimeMaxAlloc = uint64(1) << 48 // 256 TiB

// computeGoRedisAllocBytes mirrors, WITHOUT allocating, the exact byte size
// go-redis's internal/proto.Reader would ask runtime.makeslice/mallocgc for
// given a RESP type byte and declared count n — before a single byte of the
// reply body is read or validated. Only replyLen's own n < -1 rejection
// (reader.go:843) is modeled; there is no upper bound to model.
//
//   - bulk-string family ($/=/!, i.e. RespString/RespVerbatim/RespBlobError):
//     readStringReply: `make([]byte, n+2)` (reader.go:406).
//   - aggregate family (*/~/>, i.e. RespArray/RespSet/RespPush): readSlice:
//     `make([]interface{}, n)` (reader.go:432), interfaceSize bytes/element.
//
// ok is false for n < -1 (rejected pre-allocation) or n == -1 (RESP2 nil
// marker, Nil error path, no allocation), or for a type byte this mirror
// does not model (RespMap/RespAttr have their own, more complex
// makemap-hint sizing this pass does not attempt to reproduce exactly).
func computeGoRedisAllocBytes(typeByte byte, n int64) (allocBytes uint64, ok bool) {
	if n < -1 {
		return 0, false
	}
	if n == -1 {
		return 0, false
	}
	switch typeByte {
	case '$', '=', '!':
		return uint64(n) + 2, true
	case '*', '~', '>':
		return uint64(n) * interfaceSize, true
	default:
		return 0, false
	}
}

// deriveBigSafeAllocBytes maps arbitrary fuzzer input uniformly into [0,
// realAllocCeiling] — the byte range this pass exists to probe. The ceiling
// (128 MiB) is chosen for two reasons at once: it reaches well past
// FuzzRedisDeclaredCountNoPanic's own small-safe ceiling (1<<20,
// redis_fuzz_test.go's deriveSafeCount) into the "genuinely dangerous middle
// range" that file's own doc comment names but deliberately never reaches,
// while staying three orders of magnitude below goRuntimeMaxAlloc — small
// enough that this target can drive the REAL go-redis client through a REAL
// make() call every single fuzz iteration without threatening the fuzzing
// host. Because the ceiling is ~134x the small-safe bucket, the large
// majority of the mapped range sits above any legitimate ACL-command reply's
// real size (a few bytes to a few KB) — but the low end of the range (raw
// values that happen to map near 0) deliberately still overlaps the
// legitimate/small-safe zone, so FuzzRedisAllocationDisproportion's own
// envelope check has real, non-trivial signal (some inputs must genuinely
// pass) rather than being a bucket that fails unconditionally on every
// invocation regardless of input.
func deriveBigSafeAllocBytes(raw uint32) uint64 {
	const realAllocCeiling = uint64(128) << 20 // 128 MiB
	return uint64(raw) % (realAllocCeiling + 1)
}

// allocBytesToCount is deriveBigSafeAllocBytes/computeGoRedisAllocBytes's
// inverse: the declared count that makes go-redis attempt exactly
// allocBytes for the given type family.
func allocBytesToCount(typeByte byte, allocBytes uint64) int64 {
	switch typeByte {
	case '$', '=', '!':
		return int64(allocBytes) - 2
	default: // '*', '~', '>'
		return int64(allocBytes / interfaceSize)
	}
}

// runOneDoRoundTripMeasured is redis_fuzz_test.go's runOneDoRoundTrip
// plumbing (same fake-RESP-server-over-net.Pipe mirror, same real
// client.Do("ACL","SETUSER",…) round trip) plus a
// runtime.MemStats.TotalAlloc delta measurement spanning the full call.
// Panics are still recovered and reported via t.Errorf — this target's
// declared-count bucket never enters the guaranteed-panic zone
// FuzzRedisDeclaredCountNoPanic already covers, but recovering defensively
// costs nothing and keeps this target's own failure mode limited to the
// allocation-bound assertion below.
func runOneDoRoundTripMeasured(t *testing.T, resp []byte, label string) uint64 {
	t.Helper()

	clientConn, serverConn := net.Pipe()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		runFakeRedisServer(serverConn, resp)
	}()

	opts := &redis.Options{
		Addr:            "fake.invalid:6379",
		Protocol:        2,
		DisableIdentity: true,
		DialTimeout:     2 * time.Second,
		ReadTimeout:     2 * time.Second,
		WriteTimeout:    2 * time.Second,
		Dialer: func(_ context.Context, _, _ string) (net.Conn, error) {
			return clientConn, nil
		},
	}
	client := redis.NewClient(opts)

	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if rec := recover(); rec != nil {
				t.Errorf("panic (%s): %v", label, rec)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = client.Do(ctx, "ACL", "SETUSER", "kx_dyn_x", "on", ">pw").Err()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("client.Do did not return (%s)", label)
	}

	runtime.ReadMemStats(&m1)

	_ = client.Close()
	clientConn.Close()
	<-serverDone

	return m1.TotalAlloc - m0.TotalAlloc
}

// FuzzRedisAllocationDisproportion asks a different question than
// FuzzRedisDeclaredCountNoPanic: not "does this panic", but "how much does
// the client actually try to allocate, relative to how many real bytes the
// connection ever offered". Every declared count this target generates
// lands in deriveBigSafeAllocBytes's [0, 128 MiB] window: small enough to
// never threaten the fuzzing host, even though it IS a real make() call
// every iteration, not a computed estimate, but ranging well past any
// legitimate reply size — deliberately including the excluded-middle range
// FuzzRedisDeclaredCountNoPanic's own doc comment names but never reaches.
//
// limit = 1 MiB + 64*len(trailing): a single RESP reply from a real Redis
// server answering an ACL command never legitimately needs more than ~1 MiB
// (even the largest realistic case — a bulk multi-value ACL LIST/GETUSER
// array — is nowhere near this floor; empirically, this harness's own
// connection/handshake overhead alone is ~90-170 KB per round trip, so 1 MiB
// is already a generous multiple of baseline noise, not a tight bound).
// Anything the client actually attempts above that, for a connection that
// supplied only len(trailing) real bytes, is amplification with no
// defensive check behind it. Seeded only with small, genuinely-passing
// declared counts (0 or a few KB) — per this campaign's convention
// (redis_fuzz_test.go's own note on the sibling panic finding), a seed
// guaranteed to fail would halt corpus replay before mutation ever starts;
// mutation is expected to find a failing (large) declared count quickly on
// its own, which is itself the finding.
func FuzzRedisAllocationDisproportion(f *testing.F) {
	f.Add(uint8(0), uint32(0), []byte("+a\r\n")) // array, n=0, well under the envelope
	f.Add(uint8(3), uint32(0), []byte("short"))  // bulk string, n=0, well under the envelope
	f.Add(uint8(1), uint32(4096), []byte{})      // set, tiny declared byte target, under the envelope
	f.Add(uint8(2), uint32(65536), []byte("xy")) // push, still comfortably under the envelope
	f.Fuzz(func(t *testing.T, typeSel uint8, allocRaw uint32, trailing []byte) {
		if len(trailing) > 64 {
			trailing = trailing[:64]
		}

		types := []byte{'*', '~', '>', '$'}
		typeByte := types[int(typeSel)%len(types)]

		allocBytes := deriveBigSafeAllocBytes(allocRaw)
		n := allocBytesToCount(typeByte, allocBytes)

		var resp []byte
		resp = append(resp, typeByte)
		resp = append(resp, []byte(strconv.FormatInt(n, 10))...)
		resp = append(resp, '\r', '\n')
		resp = append(resp, trailing...)

		label := fmt.Sprintf("typeByte=%q n=%d allocBytes=%d len(trailing)=%d", typeByte, n, allocBytes, len(trailing))
		delta := runOneDoRoundTripMeasured(t, resp, label)

		limit := uint64(1<<20) + uint64(64)*uint64(len(trailing))
		if delta > limit {
			t.Fatalf("ALLOCATION-DISPROPORTION: typeByte=%q declared n=%d (targeting ~%d alloc bytes) — client allocated %d real bytes (TotalAlloc delta) for a connection that supplied only %d real trailing wire bytes (limit %d bytes); go-redis's replyLen (reader.go:837) has no upper-bound check, confirming no defensive bound exists",
				typeByte, n, allocBytes, delta, len(trailing), limit)
		}
	})
}
