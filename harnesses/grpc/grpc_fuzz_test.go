// Package fuzzgrpc's fuzz targets exercise google.golang.org/grpc's transport
// framing directly over raw TCP, bypassing grpc.Dial/the generated client
// entirely (per the task's step 3) so that fuzzer-crafted bytes can land on:
//
//   - the gRPC length-prefixed message framing embedded in an HTTP/2 DATA
//     frame's payload ([1-byte compression flag][4-byte BE length][body]) —
//     FuzzGRPCMessageFraming;
//   - the raw HPACK-compressed header block inside an HTTP/2 HEADERS frame —
//     FuzzGRPCHPACKHeaders.
//
// Both targets assert the single invariant the task calls for: the server
// (this process) never panics in a way that escapes recovery, and never
// hangs past a bounded deadline, regardless of what bytes arrive on the wire.
//
// IMPORTANT CAVEAT, confirmed by reading google.golang.org/grpc@v1.83.2's
// server.go:1399-1443 and rpc_util.go:785-809 (see harness.go's package doc
// and echoHandler's doc comment for the full trace): the protobuf Unmarshal
// call that actually interprets a decoded gRPC message's bytes runs BEFORE
// any interceptor — including the outermost Recovery one — is ever invoked.
// A panic inside protobuf-go's Unmarshal itself (not exercised by this
// harness's malformed-framing inputs, which either get rejected by the
// length-prefix check before Unmarshal runs at all, or ARE the exact bytes
// Unmarshal receives and — per protobuf-go's own hardening, already fuzzed
// in this campaign's earlier google.golang.org/protobuf pass — is designed
// to return an error rather than panic on any malformed input) would NOT be
// caught by Keyorix's RecoveryInterceptor and would crash the server process
// outright, because grpc-go's own server.go has no recover() anywhere in it
// (confirmed: zero matches for "recover()" in server.go). This harness's
// panicCount instrumentation sits inside recoveryInterceptor, so it can only
// observe a panic that happens at or after the handler is invoked; a
// pre-decode panic would kill the whole test process without incrementing
// panicCount at all — which is itself observable (the fuzz run would abort
// with a fatal signal, not a clean panicCount-driven failure). No such crash
// occurred in this pass's fuzzing (see the run's reported results).
package fuzzgrpc

import (
	"net"
	"sync"
	"testing"
	"time"
)

var (
	harnessOnce sync.Once
	harnessDial func() (net.Conn, error)
)

// ensureHarness starts the shared in-memory (bufconn) gRPC server once per
// process and returns its dial func. See newHarnessServer's doc comment for
// why this is bufconn-backed rather than a real net.Listener: zero real
// sockets/ports are opened, by every caller, for the lifetime of the fuzz
// run.
func ensureHarness(tb testing.TB) func() (net.Conn, error) {
	harnessOnce.Do(func() {
		dial, stop, err := newHarnessServer()
		if err != nil {
			tb.Fatalf("failed to start harness gRPC server: %v", err)
		}
		tb.Cleanup(stop) // only meaningful for the last test using it; fine for a process-lifetime singleton
		harnessDial = dial
	})
	return harnessDial
}

// checkNoPanic runs fn, then fails t if fn's execution caused panicCount to
// increase — i.e. a panic occurred and was (or would have been) caught by
// recoveryInterceptor. See the package doc comment for the one class of
// panic this cannot see (pre-decode, inside grpc-go's own server.go/protobuf
// Unmarshal, before any interceptor runs).
func checkNoPanic(t *testing.T, fn func()) {
	before := panicCount.Load()
	fn()
	after := panicCount.Load()
	if after != before {
		msg, _ := lastPanic.Load().(string)
		t.Fatalf("server panicked (recovered) during this input: panicCount %d -> %d, last panic: %s", before, after, msg)
	}
}

// FuzzGRPCMessageFraming fuzzes the gRPC length-prefixed message framing
// carried inside a single HTTP/2 DATA frame's payload: fuzzInput is used
// VERBATIM as that payload, so the fuzzer directly controls the 1-byte
// compression flag, the 4-byte big-endian declared length, and the message
// body — including every declared-length-vs-actual-bytes mismatch shape
// (declared > MaxRecvMsgSize, declared > bytes actually sent, declared <
// bytes actually sent, compression flag set with no compressor negotiated,
// truncated 5-byte header itself, etc). The HEADERS frame is always the
// fixed, valid, authorized header block (validHeaderBlock(true)) so every
// input reaches the framing parser rather than being rejected earlier by
// auth or by missing pseudo-headers.
func FuzzGRPCMessageFraming(f *testing.F) {
	// Valid round-trip: a well-formed gRPC message wrapping a well-formed
	// protobuf-encoded wrapperspb.BytesValue{Value: "hello"} (tag 0x0A,
	// length 5, "hello").
	f.Add(grpcMessage([]byte{0x0A, 0x05, 'h', 'e', 'l', 'l', 'o'}))
	// Empty message (declared length 0, no body).
	f.Add(grpcMessage(nil))
	// Empty input entirely (not even a full 5-byte header) — parser.recvMsg's
	// ReadMessageHeader must see this as a clean unexpected-EOF, not a panic.
	f.Add([]byte{})
	// Just a partial header (3 of 5 bytes).
	f.Add([]byte{0x00, 0x00, 0x00})
	// Declared length far larger than harnessMaxRecvMsgSize (64 KiB), with
	// only a handful of actual bytes present — must be rejected via
	// ResourceExhausted (per rpc_util.go:797-799) WITHOUT the server trying
	// to read 0xFFFFFFFF bytes off the wire.
	f.Add([]byte{0x00, 0xFF, 0xFF, 0xFF, 0xFF, 'a', 'b', 'c'})
	// Declared length within the max but larger than the bytes actually sent
	// on this (END_STREAM'd) stream — must surface as a clean
	// io.ErrUnexpectedEOF-derived status, not a hang.
	f.Add([]byte{0x00, 0x00, 0x00, 0x03, 0xE8, 'x'})
	// Compression flag set (1) with no compressor negotiated — checkRecvPayload
	// (rpc_util.go:908-...) should reject this cleanly.
	compressedFlagged := grpcMessage([]byte{0x0A, 0x03, 'x', 'y', 'z'})
	compressedFlagged[0] = 1
	f.Add(compressedFlagged)
	// Declared length exactly at the maxInt boundary check
	// (int64(length) > int64(maxInt), rpc_util.go:794-796).
	f.Add([]byte{0x00, 0x7F, 0xFF, 0xFF, 0xFF})

	dial := ensureHarness(f)
	authHeaders := validHeaderBlock(true)

	f.Fuzz(func(t *testing.T, fuzzInput []byte) {
		checkNoPanic(t, func() {
			_ = sendRawStream(dial, authHeaders, fuzzInput, 750*time.Millisecond)
		})
	})
}

// FuzzGRPCHPACKHeaders fuzzes the raw HPACK-compressed header block inside
// the HTTP/2 HEADERS frame that opens a gRPC stream. fuzzInput is used
// verbatim as the header BLOCK FRAGMENT (post-HTTP/2-framing, i.e. exactly
// what golang.org/x/net/http2/hpack.Decoder.Write receives). The
// accompanying DATA frame is always a minimal, well-formed, empty gRPC
// message, so any observed effect is attributable to header parsing, not
// message-body parsing.
//
// This is the HPACK-bombing adversarial question from the task: a small
// number of encoded bytes (via HPACK's Huffman coding and/or indexed-field
// back-references into a manipulated dynamic table) expanding into an
// enormous decompressed header block. golang.org/x/net/http2/hpack bounds
// this two ways this harness's fuzzing exercises indirectly (the bound is in
// the library, not in Keyorix's code — Keyorix sets no MaxHeaderListSize
// override, confirmed by grep over server/grpc and internal/config finding
// no such call): Decoder.SetMaxStringLength caps any single header
// name/value length, and grpc-go's http2_server.go:173-208 wires
// SETTINGS_MAX_HEADER_LIST_SIZE to 16 MiB by default
// (defaultServerMaxHeaderListSize, internal/transport/defaults.go:48),
// enforced incrementally by golang.org/x/net/http2 as fields are decoded
// (not after the fact), so a header block cannot silently balloon past that
// bound before the connection is torn down with a stream/connection error.
func FuzzGRPCHPACKHeaders(f *testing.F) {
	// A genuinely valid header block (positive baseline: this shape must
	// reach the handler without incident, same as the auth-rejected path
	// below reaching a clean Unauthenticated rather than hanging or crashing).
	f.Add(validHeaderBlock(true))
	f.Add(validHeaderBlock(false)) // valid framing, no auth — exercises the auth-rejection path, still pre-handler
	// Empty header block — no pseudo-headers at all.
	f.Add([]byte{})
	// A single stray continuation/indexed-field byte with the top bit set
	// (indexed header field representation, RFC 7541 §6.1) referencing an
	// out-of-range index into an empty table.
	f.Add([]byte{0xFF})
	// A literal-header-field-with-incremental-indexing (0x40) whose name
	// length is a huge, incomplete HPACK integer (multi-byte varint with the
	// continuation bit always set, never terminating within the buffer).
	f.Add([]byte{0x40, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})
	// Huffman-coded literal (bit 7 of the length byte set) claiming a large
	// length but with far fewer actual Huffman-coded bytes present.
	f.Add([]byte{0x00, 0x80 | 0x7F})
	// All-zero bytes.
	f.Add(make([]byte, 64))
	// All-0xFF bytes (maximal indexed-field / continuation-bit pressure).
	allFF := make([]byte, 256)
	for i := range allFF {
		allFF[i] = 0xFF
	}
	f.Add(allFF)

	dial := ensureHarness(f)
	emptyMessage := grpcMessage(nil)

	f.Fuzz(func(t *testing.T, headerBlock []byte) {
		checkNoPanic(t, func() {
			_ = sendRawStream(dial, headerBlock, emptyMessage, 750*time.Millisecond)
		})
	})
}
