// Fuzz harness for github.com/redis/go-redis/v9 — the Redis RESP2/RESP3
// wire-protocol client keyorix's dynamic-secrets (internal/dynamic/redis.go)
// and rotation (internal/rotation/redis.go) engines use to connect, via an
// operator-configured admin DSN, to a TARGET Redis server and run ACL
// commands (ACL SETUSER / ACL DELUSER). Version pinned to keyorix's go.mod
// (v9.22.0).
//
// Trust-model note (see harnesses/libs/redis-review-notes.md for the full
// writeup — same framing as the sibling pgx/v5 pass, harnesses/libs/
// postgres-review-notes.md): the target Redis server is NOT necessarily
// keyorix's own trusted infrastructure — it is whatever server an operator
// points a dynamic-secrets/rotation backend at, which realistically includes
// a customer's own (possibly compromised) Redis instance, or one reachable
// via DNS rebinding (connectRedis's own G48 dial-time re-validation is direct
// evidence keyorix's engineers do not treat the resolved target as trusted
// network infrastructure). If that target sends malicious/malformed RESP
// bytes in reply to an ACL command, go-redis's client-side parser
// (internal/proto.Reader, reached through the generic *redis.Cmd.readReply
// that client.Do(...) uses — the exact call shape both real call sites use)
// is the front line with no keyorix-side filter.
//
// Both real call sites use client.Do(ctx, "ACL", ...).Err() — the generic,
// untyped Cmd path (command.go: func (cmd *Cmd) readReply(rd *proto.Reader)
// error { cmd.val, err = rd.ReadReply(); return err }), which imposes no
// expectation on the reply's RESP type. A malicious server answering an ACL
// SETUSER with an aggregate type (array/map/set/push) or a bulk string
// instead of the expected "+OK" status line reaches proto.Reader.readSlice /
// readMap / readStringReply exactly as fuzzed here.
//
// FuzzRedisDeclaredCountNoPanic drives a REAL *redis.Client through a real
// TCP-shaped connection (net.Pipe) and a real client.Do("ACL", "SETUSER", …)
// round-trip, against a minimal fake Redis server that answers the mandatory
// HELLO handshake with a redis error (forcing RESP2 fallback with no AUTH,
// since no password is configured) and then answers the real command with a
// fuzzed RESP header: <type><declared-count>\r\n, optionally followed by a
// short amount of fuzzed trailing bytes and then connection close. This
// targets vulnerability class (a)/(c) from the assignment: a length/count
// prefix the decoder trusts to build an allocation or iterate a loop, with
// no cross-check against how many bytes/elements the connection actually
// has to offer.
package libsfuzz

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// readRESPCommand reads and discards one client-sent RESP2 command. Every
// outgoing command go-redis ever writes is an array of bulk strings (see
// go-redis's internal/proto/writer.go: WriteArgs -> writeLen('*', n) then
// bytes() -> writeLen('$', len) per arg) — this fake server never needs to
// understand a command's contents, only skip over it so the next thing on
// the wire is the fuzzed reply this harness controls.
func readRESPCommand(r *bufio.Reader) error {
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if len(line) < 3 || line[0] != '*' {
		return fmt.Errorf("fake redis server: expected array header, got %q", line)
	}
	n, err := strconv.Atoi(strings.TrimSpace(line[1 : len(line)-2]))
	if err != nil {
		return fmt.Errorf("fake redis server: bad array header %q: %w", line, err)
	}
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if len(hdr) < 2 || hdr[0] != '$' {
			return fmt.Errorf("fake redis server: expected bulk header, got %q", hdr)
		}
		blen, err := strconv.Atoi(strings.TrimSpace(hdr[1 : len(hdr)-2]))
		if err != nil {
			return fmt.Errorf("fake redis server: bad bulk length %q: %w", hdr, err)
		}
		if blen < 0 {
			return fmt.Errorf("fake redis server: negative bulk length %q", hdr)
		}
		if _, err := io.CopyN(io.Discard, r, int64(blen)+2); err != nil {
			return err
		}
	}
	return nil
}

// runFakeRedisServer plays just enough of the server side of the RESP wire
// protocol for redis.NewClient's connection-init handshake to complete, then
// answers the caller's real command with respBytes verbatim (whatever shape
// the fuzz input constructed — a well-formed reply, a malformed one, or a
// declared-count header with nothing behind it). Rejecting HELLO with a
// redis error (a real -ERR line, so isRedisError(...) is true) forces
// baseClient.initConn's documented fallback path: helloFallbackToRESP2 with
// no follow-up AUTH (the fake client under test carries no password) and no
// further init pipeline commands (DisableIdentity: true skips CLIENT
// SETINFO; DB==0 skips SELECT; no ClientName/ReadOnly/tracking configured)
// — exactly two requests cross the wire: HELLO, then the real command.
func runFakeRedisServer(conn net.Conn, respBytes []byte) {
	defer conn.Close()
	br := bufio.NewReader(conn)

	if err := readRESPCommand(br); err != nil { // HELLO
		return
	}
	if _, err := conn.Write([]byte("-ERR unknown command 'HELLO'\r\n")); err != nil {
		return
	}

	if err := readRESPCommand(br); err != nil { // ACL SETUSER (or whatever Do() sent)
		return
	}
	_, _ = conn.Write(respBytes)
}

// runOneDoRoundTrip drives one real client.Do("ACL","SETUSER",…) call
// against a fake server that replies with resp, asserting only two things:
// no panic escapes, and the call returns within the deadline (a genuine
// desync/hang is reported as a test failure too, distinctly from a panic).
// Shared by both fuzz targets below so the connection/handshake plumbing is
// written once.
func runOneDoRoundTrip(t *testing.T, resp []byte, label string) {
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
		// Exact real-call shape from internal/dynamic/redis.go's Issue()/Revoke()
		// and internal/rotation/redis.go's SetUserPassword().
		_ = client.Do(ctx, "ACL", "SETUSER", "kx_dyn_x", "on", ">pw").Err()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("client.Do did not return (%s)", label)
	}

	_ = client.Close()
	clientConn.Close()
	<-serverDone
}

// runOneDoRoundTripNoRecover is runOneDoRoundTrip's plumbing without the
// panic-swallowing recover — used only by the deterministic regression test
// in redis_debug_test.go, which needs the panic to actually propagate so it
// can assert on it directly.
func runOneDoRoundTripNoRecover(t *testing.T, resp []byte) {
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
	defer func() {
		_ = client.Close()
		clientConn.Close()
		<-serverDone
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = client.Do(ctx, "ACL", "SETUSER", "kx_dyn_x", "on", ">pw").Err()
}

// FuzzRedisDeclaredCountNoPanic is the structural, self-checking target:
// regardless of what RESP type byte, declared count, and trailing bytes a
// malicious server sends in reply to an ACL command, the real go-redis
// client (driven through client.Do, matching both of keyorix's actual call
// sites) must never panic.
//
// countRaw is deliberately NOT bit-masked/truncated to a "plausible" range
// before use — the whole point is to let the fuzzer freely explore the full
// int64 declared-count space a hostile server can claim. What IS bounded,
// for the fuzzing HOST's own safety, is which magnitude bucket a given raw
// value lands in (see deriveSafeCount): every raw input maps either to a
// small, always-safe count, or to a count so large that Go's own slice/map
// size-vs-uintptr-overflow guard rejects it before any real allocation is
// attempted (mem > maxAlloc, checked prior to mallocgc — see runtime
// makeslice). The genuinely dangerous middle range (large enough to actually
// exhaust host memory, too small to trip that guard) is intentionally never
// reachable from any raw input, so a panic caught here is always a
// same-instant, zero-real-allocation panic, never an actual OOM race. This
// mirrors this campaign's existing convention of bounding a fuzz corpus
// against the fuzzing host's own resource limits (e.g. the pgx harness's
// `if len(body) > 4096 { return }`), just applied to an integer's magnitude
// bucket instead of a byte slice's length.
func FuzzRedisDeclaredCountNoPanic(f *testing.F) {
	// Seeds: every aggregate/bulk RESP type this reader treats as
	// count/length-prefixed, at a genuinely valid small count, plus the
	// documented RESP2 "IsNilReply" special case.
	f.Add(uint8(0), int64(0), []byte{})         // "*0\r\n" — empty array, valid
	f.Add(uint8(1), int64(0), []byte{})         // "%0\r\n" — empty map, valid
	f.Add(uint8(2), int64(0), []byte{})         // "~0\r\n" — empty set, valid
	f.Add(uint8(3), int64(0), []byte{})         // ">0\r\n" — empty push, valid
	f.Add(uint8(4), int64(0), []byte{})         // "$0\r\n" — empty bulk string, valid
	f.Add(uint8(0), int64(3), []byte("+a\r\n")) // array claims 3, only 1 element present
	f.Add(uint8(4), int64(5), []byte("ab"))     // bulk string claims 5 bytes, only 2 present
	f.Add(uint8(0), int64(-1), []byte{})        // "*-1\r\n" — RESP2 nil array, valid
	f.Add(uint8(4), int64(-1), []byte{})        // "$-1\r\n" — RESP2 nil bulk, valid
	// The two seeds below are commented out deliberately (not added), mirroring
	// the pgx harness's own documented convention: go test -fuzz treats a
	// failing seed as an immediate halt during corpus replay, before the
	// mutation phase ever starts. Recorded here so the omission isn't lost:
	//   f.Add(uint8(0), int64(math.MaxInt64), []byte{})  // array: guaranteed
	//     mem>maxAlloc panic in runtime.makeslice (CONFIRMED — see report).
	//   f.Add(uint8(4), int64(math.MaxInt64), []byte{})  // bulk string: same
	//     guaranteed panic via readStringReply's make([]byte, n+2).
	// UNLIKE the sibling pgx harness's equivalent note, Go's native mutator
	// did NOT rediscover this on its own within a 90s/177k-exec live run
	// (see redis-review-notes.md Section 3.2 for the full investigation,
	// including the forced-positive-control run that confirms the harness's
	// own detection mechanism is sound). The bug is CONFIRMED via the
	// deterministic reproduction in redis_debug_test.go, not via organic
	// rediscovery here — recorded honestly rather than left to imply the
	// fuzzer found it unassisted.
	f.Fuzz(func(t *testing.T, typeSel uint8, countRaw int64, trailing []byte) {
		if len(trailing) > 64 {
			trailing = trailing[:64]
		}

		types := []byte{'*', '%', '~', '>', '$'}
		typeByte := types[int(typeSel)%len(types)]

		count := deriveSafeCount(countRaw)

		var resp []byte
		resp = append(resp, typeByte)
		resp = append(resp, []byte(strconv.FormatInt(count, 10))...)
		resp = append(resp, '\r', '\n')
		resp = append(resp, trailing...)

		runOneDoRoundTrip(t, resp, fmt.Sprintf("typeByte=%q count=%d len(trailing)=%d", typeByte, count, len(trailing)))
	})
}

// FuzzRedisBoundedMismatchNoPanic is the complementary broad/clean target:
// same declared-count-vs-actual-bytes mismatch shape as
// FuzzRedisDeclaredCountNoPanic, but the count is ALWAYS kept in the small,
// unambiguously-safe magnitude bucket (never routed into the
// guaranteed-overflow zone). Its job is to soak the rest of the
// declared/actual mismatch space at plausible real-world scale — a
// server claiming a few dozen array elements or a few KB bulk-string
// payload but sending fewer bytes/elements than it claimed, including
// negative-but-not-(-1) lengths, RESP2's nil markers, and every aggregate
// type this reader special-cases (map/set/push/attr) — for a genuine
// sustained mutation run, uninterrupted by the already-confirmed
// large-magnitude panic in FuzzRedisDeclaredCountNoPanic.
func FuzzRedisBoundedMismatchNoPanic(f *testing.F) {
	f.Add(uint8(0), int32(5), []byte("+a\r\n+b\r\n"))       // array claims 5, only 2 elements present
	f.Add(uint8(1), int32(3), []byte("+k\r\n+v\r\n"))       // map claims 3 pairs, only 1 present
	f.Add(uint8(4), int32(1000), []byte("short"))           // bulk string claims 1000 bytes, 5 present
	f.Add(uint8(0), int32(0), []byte{})                     // empty array, valid
	f.Add(uint8(4), int32(-1), []byte{})                    // "$-1\r\n" nil bulk, valid
	f.Add(uint8(0), int32(-1), []byte{})                    // "*-1\r\n" nil array, valid
	f.Add(uint8(2), int32(-5), []byte{})                    // invalid: n < -1, must error not panic
	f.Add(uint8(5), int32(2), []byte("+a\r\n+b\r\n+c\r\n")) // RespAttr('|'): attribute pairs + trailing reply
	f.Fuzz(func(t *testing.T, typeSel uint8, countRaw int32, trailing []byte) {
		if len(trailing) > 4096 {
			trailing = trailing[:4096]
		}

		types := []byte{'*', '%', '~', '>', '$', '|'}
		typeByte := types[int(typeSel)%len(types)]

		// Deliberately bounded to a real-world-plausible magnitude — this
		// target's whole point is sustained clean fuzzing of the mismatch
		// shape without ever entering the already-confirmed panic zone.
		count := int64(countRaw % 100_000)

		var resp []byte
		resp = append(resp, typeByte)
		resp = append(resp, []byte(strconv.FormatInt(count, 10))...)
		resp = append(resp, '\r', '\n')
		resp = append(resp, trailing...)

		runOneDoRoundTrip(t, resp, fmt.Sprintf("typeByte=%q count=%d len(trailing)=%d", typeByte, count, len(trailing)))
	})
}

// deriveSafeCount maps a raw fuzzed int64 into one of two magnitude buckets,
// never the dangerous middle ground:
//
//   - |raw| is used directly, uncapped in sign/shape, whenever its
//     magnitude is already small (<= 1<<20 ~ 1,048,576) — large enough to
//     exercise real allocation sizes (a few MB for []interface{}/map, up to
//     ~1MB for a bulk string) without threatening the fuzzing host, and
//     negative values (including -1, RESP2's nil marker) pass through
//     unmodified so replyLen's own `n < -1` rejection path is exercised too.
//   - Otherwise (raw's magnitude is large), the count is forced up into the
//     guaranteed-overflow zone (bit 62 always set) rather than left at
//     whatever large-but-plausible value raw naturally encoded — this is
//     what keeps the harness itself from ever attempting a real
//     multi-gigabyte allocation.
func deriveSafeCount(raw int64) int64 {
	abs := raw
	if abs < 0 {
		abs = -abs // note: -abs of math.MinInt64 overflows back to itself (negative) — falls into the "large magnitude" branch below, which is fine, it still only ever produces a safe bucket.
	}
	const smallBound = 1 << 20
	if abs >= 0 && abs <= smallBound {
		return raw
	}
	// Guaranteed mem>maxAlloc / MulUintptr-overflow zone for every element
	// size this reader ever uses (1 byte for a bulk string, 16 bytes for
	// []interface{}/map[interface{}]interface{}): 1<<62 elements times any
	// of those sizes overflows a 64-bit uintptr or dwarfs runtime.maxAlloc
	// (which is bounded well under 1<<50 on every supported 64-bit
	// platform), so runtime.makeslice/makemap's own pre-allocation guard
	// rejects it before touching a single byte of real memory.
	return int64(1)<<62 | (raw & 0x3FFFFFFFFFFFFFF)
}
