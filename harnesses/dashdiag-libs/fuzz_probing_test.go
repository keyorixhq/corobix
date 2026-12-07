// Package dashdiaglibsfuzz fuzzes github.com/prometheus-community/pro-bing's
// ICMP echo-reply parsing path, as used by dashdiag's network collectors
// (github.com/keyorixhq/dashdiag: internal/collectors/network_quick.go
// tryOnePing/singlePingRTT-equivalent call sites, and network_deep.go's
// singlePingRTT) via goping.NewPinger(host) -> p.Run(). Both call sites use
// pro-bing's library defaults for Pinger.Size (never overridden by dashdiag)
// and vary only Count/Interval/Timeout/Privileged/Source -- none of which
// affect the receive-parsing path fuzzed here.
//
// Threat model: dashdiag pings hosts as part of routine network diagnostics
// (default gateway, 8.8.8.8, and any host an operator points `dsd` at).
// ICMP is connectionless and trivially spoofable by anything on-path or on
// the same broadcast domain -- a malicious or compromised host, or a
// machine-in-the-middle, can inject an ICMP "reply" with attacker-chosen
// bytes that pro-bing will parse. This harness feeds exactly those bytes
// into the real parsing call, in-process, with no sockets.
//
// --- Call-path facts (read from source before writing this harness) ---
//
// pro-bing v0.9.1, ping.go:
//   - Pinger.recvICMP (ping.go:753) allocates ONE fixed-size buffer per
//     Pinger.Run() invocation: p.getMessageLength()+offset bytes.
//     getMessageLength() (utils_linux.go/utils_other.go) = p.Size + 8.
//     dashdiag never sets Pinger.Size, so it stays at the library default
//     timeSliceLength+trackerLength = 8+16 = 24 -> a 32-byte buffer on
//     Linux and most platforms, or 52 bytes on macOS UNPRIVILEGED pings
//     (offset=20, a workaround for https://github.com/golang/go/issues/47369
//     baked into recvICMP itself).
//   - Every incoming datagram is read into that SAME fixed buffer via
//     conn.ReadFrom(bytes); recv.bytes is NEVER resliced to the actual
//     received byte count (recv.nbytes) before parsing -- processPacket
//     parses the FULL fixed-size buffer, not recv.bytes[:recv.nbytes]. A
//     short/malicious reply therefore reaches ParseMessage zero-padded out
//     to the fixed buffer length (Go's make() zero-fills), never truncated
//     and never overrun. This bounds the realistic attacker input to
//     EXACTLY the fixed buffer length -- see FuzzICMPParseMessageFixedLength
//     below, which fuzzes that exact shape as well as arbitrary lengths.
//   - processPacket (ping.go:819-905) strips a spurious leading IPv4 header
//     via the unexported stripIPv4Header (ping.go:1055, IPv4-only) then
//     calls icmp.ParseMessage(proto, recv.bytes) (ping.go:832)
//     UNCONDITIONALLY -- for every received datagram, regardless of ICMP
//     type -- before pro-bing's own type switch (ping.go:863) rejects
//     anything that isn't an Echo Reply body. That means a spoofed reply of
//     ANY ICMP type (Destination Unreachable, Time Exceeded, Parameter
//     Problem, Extended Echo Request/Reply, or an unrecognized type) reaches
//     x/net/icmp's full parseFns dispatch table (message.go:115), not just
//     the Echo parser. This harness fuzzes ALL of those message-body
//     parsers, matching what pro-bing's real call site actually exercises.
//   - stripIPv4Header itself is unexported, so it can't be called directly
//     from outside the probing package without vendoring. Manual review
//     (every index bounds-checked against len(b) before use; the final
//     `n - l` result can go negative but is only ever stored as a reported
//     byte count, never used to reslice) found no path to an out-of-bounds
//     access inside it. It is exercised here via a byte-for-byte port
//     (stripIPv4HeaderPort, kept in sync with ping.go:1055-1068 @ v0.9.1,
//     clearly marked as a port of unexported code, not the genuine
//     function) chained in front of ParseMessage in
//     FuzzICMPParseMessageAfterIPv4HeaderStrip, so the full realistic IPv4
//     receive pipeline is covered end to end, not just ParseMessage alone.
//
// golang.org/x/net v0.56.0 (pinned by pro-bing's own go.mod -- the actual
// version pro-bing v0.9.1 depends on and that dashdiag therefore ships):
//   - ParseMessage (icmp/message.go:139) checks len(b) < 4 up front, then
//     dispatches on b[0] via parseFns to one of: parseEcho, parseDstUnreach,
//     parseTimeExceeded, parseParamProb, parsePacketTooBig,
//     parseExtendedEchoRequest, parseExtendedEchoReply, or the default
//     parseRawBody.
//   - The multipart-body parsers (DstUnreach/TimeExceeded/ParamProb) read a
//     declared length byte (b[1] for ICMPv4, b[0] for ICMPv6) BEFORE
//     validating it against the actual remaining buffer
//     (icmp/multipart.go:parseMultipartMessageBody, icmp/extension.go:
//     parseExtensions) -- exactly the "declared length drives an allocation
//     before validation" shape this campaign has found real bugs in
//     elsewhere (mysql readColumns, redis replyLen). Reading it closely:
//     parseExtensions clamps an out-of-range declared length to 128 and
//     bails with errNoExtension if even that doesn't fit
//     (extension.go:65-70), and on ANY extension-parse error
//     parseMultipartMessageBody discards the declared length entirely and
//     recomputes it from the ACTUAL remaining bytes (`l = len(b) - 4`,
//     multipart.go:121) before allocating -- so the declared length is
//     never used to size an allocation that isn't already re-validated
//     against real remaining input. FuzzICMPParseMessage's
//     assertNoAllocationAmplification oracle asserts this holds (every
//     parsed body's variable-length data is bounded by the input length
//     that was fed in), rather than just trusting the "no panic" oracle.
//
// Given how consistently every parse function in this call path bounds-checks
// before slicing, and how the multipart declared-length path specifically
// re-validates before allocating, the working hypothesis going in was that
// this is a well-hardened, likely-already-fuzzed-upstream package -- a
// negative finding here (a clean, well-exercised harness with no crashes)
// would be a legitimate and useful result, not a wasted effort. See the PR
// description for the real numbers this harness produced.
package dashdiaglibsfuzz

import (
	"fmt"
	"testing"

	"golang.org/x/net/icmp"
)

// iana protocol numbers, matching pro-bing's own unexported constants
// (ping.go: protocolICMP = 1, protocolIPv6ICMP = 58) and
// golang.org/x/net/internal/iana (unexported to us -- internal/ package).
const (
	protocolICMP     = 1
	protocolIPv6ICMP = 58
)

// pro-bing's actual fixed receive-buffer lengths for dashdiag's unmodified
// default Pinger.Size (see doc comment above).
const (
	defaultBufLen      = 32 // Linux / most platforms, privileged or unprivileged
	darwinUnprivBufLen = 52 // macOS unprivileged UDP ping: +20-byte IPv4-header offset
)

// callParseMessage is the panic-detection oracle: pro-bing's own call site
// (ping.go:832) does not recover from a panic in icmp.ParseMessage -- if it
// panics, the panic propagates out of the goroutine running runLoop and
// (via errgroup) crashes the whole Pinger.Run() call, taking down whatever
// dashdiag collector invoked it. That makes "does this panic" a real,
// user-visible severity on its own, independent of the allocation check.
func callParseMessage(t *testing.T, proto int, b []byte) *icmp.Message {
	t.Helper()
	var m *icmp.Message
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("PANIC in icmp.ParseMessage(proto=%d, %d-byte input): %v\ninput: %x", proto, len(b), r, b)
			}
		}()
		m, _ = icmp.ParseMessage(proto, b)
	}()
	return m
}

// assertNoAllocationAmplification is the self-checking oracle for the
// declared-length-drives-allocation shape: every variable-length slice
// ParseMessage's body parsers can produce must be bounded by the input
// length that was actually fed in. A violation here would mean some parser
// trusted an attacker-declared length field to size an allocation (or an
// extension list) without clamping it to the real remaining bytes -- the
// exact class of bug this campaign has found in mysql/redis wire parsers.
func assertNoAllocationAmplification(t *testing.T, inputLen int, m *icmp.Message) {
	t.Helper()
	if m == nil {
		return
	}
	ceiling := inputLen
	check := func(label string, n int) {
		if n > ceiling {
			t.Fatalf("ALLOCATION AMPLIFICATION: %s has length %d, exceeding input length %d (proto body %T)", label, n, ceiling, m.Body)
		}
	}
	checkExtensions := func(exts []icmp.Extension) {
		for i, ext := range exts {
			switch e := ext.(type) {
			case *icmp.RawExtension:
				check(fmt.Sprintf("Extensions[%d].(*RawExtension).Data", i), len(e.Data))
			case *icmp.InterfaceIdent:
				check(fmt.Sprintf("Extensions[%d].(*InterfaceIdent).Addr", i), len(e.Addr))
				check(fmt.Sprintf("Extensions[%d].(*InterfaceIdent).Name", i), len(e.Name))
			case *icmp.MPLSLabelStack:
				check(fmt.Sprintf("Extensions[%d].(*MPLSLabelStack).Labels", i), len(e.Labels)*4)
			}
		}
	}
	switch b := m.Body.(type) {
	case *icmp.Echo:
		check("Echo.Data", len(b.Data))
	case *icmp.DstUnreach:
		check("DstUnreach.Data", len(b.Data))
		checkExtensions(b.Extensions)
	case *icmp.TimeExceeded:
		check("TimeExceeded.Data", len(b.Data))
		checkExtensions(b.Extensions)
	case *icmp.ParamProb:
		check("ParamProb.Data", len(b.Data))
		checkExtensions(b.Extensions)
	case *icmp.PacketTooBig:
		check("PacketTooBig.Data", len(b.Data))
	case *icmp.ExtendedEchoRequest:
		checkExtensions(b.Extensions)
	case *icmp.RawBody:
		check("RawBody.Data", len(b.Data))
	}
}

// FuzzICMPParseMessage fuzzes icmp.ParseMessage directly with
// arbitrary-length input, for both ICMPv4 and ICMPv6 protocol numbers --
// this is the literal function pro-bing's processPacket calls
// unconditionally on every received datagram (ping.go:832), for every ICMP
// type its parseFns table knows about, not only the Echo Reply pro-bing
// itself goes on to accept.
func FuzzICMPParseMessage(f *testing.F) {
	seeds := map[string][]byte{
		"echo_reply_v4_min":       {0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01},
		"echo_reply_v4_with_data": append([]byte{0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01}, make([]byte, 24)...),
		"echo_reply_v6_min":       {0x81, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01},
		"dst_unreach_v4":          append([]byte{0x03, 0x01, 0x00, 0x00}, make([]byte, 32)...),
		"time_exceeded_v4":        append([]byte{0x0b, 0x00, 0x00, 0x00}, make([]byte, 32)...),
		"param_prob_v4":           append([]byte{0x0c, 0x00, 0x00, 0x00, 0x00}, make([]byte, 32)...),
		"packet_too_big_v6":       append([]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xdc}, make([]byte, 16)...),
		"extended_echo_req_v4":    append([]byte{0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, make([]byte, 16)...),
		"extended_echo_reply_v4":  {0x2b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00},
		"too_short_1byte":         {0x08},
		"too_short_3bytes":        {0x08, 0x00, 0x00},
		"empty":                   {},
		"echo_zero_data_v4":       {0x08, 0x00, 0x00, 0x00},             // type=Echo, bodyLen=0 after 4-byte header
		"echo_zero_data_v4_reply": {0x00, 0x00, 0x00, 0x00},             // type=EchoReply, bodyLen=0
		"echo_short_data_v6":      {0x80, 0x00, 0x00, 0x00, 0x00, 0x00}, // type=EchoRequest(128), bodyLen=2
		"declared_len_overrun_v4": {0x03, 0xff, 0x00, 0x00, 0x01, 0x02}, // b[1]=0xff -> declared ext length 4*255=1020, far past actual 2 remaining bytes
	}
	for name, s := range seeds {
		f.Add(s)
		_ = name
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 8192 {
			// ICMP payloads over real links are bounded far below this; cap
			// the search space rather than spend fuzz budget on lengths no
			// real network path (or pro-bing's own fixed buffer) can deliver.
			t.Skip()
		}
		for _, proto := range []int{protocolICMP, protocolIPv6ICMP} {
			// EXACT-capacity copy, not append([]byte(nil), b...): append's
			// growth strategy can hand back a slice with cap() > len(), and
			// slicing past len() up to cap() is legal Go (reads zero-fill,
			// no panic) -- that slack would silently mask a real
			// out-of-bounds bug that only manifests when cap()==len(),
			// which is exactly pro-bing's real shape (make([]byte, N), read
			// into it, parsed as-is; see doc comment above). Caught during
			// this harness's own positive-control validation: an
			// append-copied 4-byte seed failed to reproduce a deliberately
			// planted parseEcho bug that a cap==len literal DID reproduce.
			cp := make([]byte, len(b))
			copy(cp, b)
			m := callParseMessage(t, proto, cp)
			assertNoAllocationAmplification(t, len(cp), m)
		}
	})
}

// FuzzICMPParseMessageFixedLength mirrors pro-bing's ACTUAL deployed shape
// for dashdiag: a fixed-length receive buffer (defaultBufLen or
// darwinUnprivBufLen -- see doc comment above), fuzzer-controlled in every
// byte position. This is a superset of what a spoofed ICMP reply, however
// short, can actually deliver into that buffer in production: pro-bing pads
// short reads with the buffer's pre-existing zero bytes and never truncates
// the slice passed to ParseMessage (recv.bytes, not recv.bytes[:n]).
func FuzzICMPParseMessageFixedLength(f *testing.F) {
	f.Add(make([]byte, defaultBufLen))
	f.Add(append([]byte{0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01}, make([]byte, defaultBufLen-8)...))

	f.Fuzz(func(t *testing.T, fill []byte) {
		for _, bufLen := range []int{defaultBufLen, darwinUnprivBufLen} {
			b := make([]byte, bufLen) // zero-filled, exactly like pro-bing's make() in recvICMP
			n := copy(b, fill)        // only the first n bytes are "received"; the rest stays zero
			_ = n
			for _, proto := range []int{protocolICMP, protocolIPv6ICMP} {
				m := callParseMessage(t, proto, b)
				assertNoAllocationAmplification(t, len(b), m)
			}
		}
	})
}

// stripIPv4HeaderPort is a byte-for-byte port of pro-bing v0.9.1's unexported
// stripIPv4Header (ping.go:1055-1068), reproduced here ONLY because it is
// unexported and this harness cannot call the genuine function without
// vendoring pro-bing's source. This is a PORT for coverage of the realistic
// IPv4 receive pipeline, not a test of the genuine function -- if pro-bing
// changes this logic in a future version, this port will silently drift out
// of sync. Kept intentionally tiny and commented with the exact source lines
// it mirrors so a re-sync is a 30-second diff against the real file.
func stripIPv4HeaderPort(n int, b []byte) int {
	if len(b) < 20 {
		return n
	}
	l := int(b[0]&0x0f) << 2
	if 20 > l || l > len(b) {
		return n
	}
	if b[0]>>4 != 4 {
		return n
	}
	copy(b, b[l:])
	return n - l
}

// FuzzICMPParseMessageAfterIPv4HeaderStrip chains stripIPv4HeaderPort in
// front of ParseMessage, matching processPacket's actual IPv4 pipeline
// (ping.go:819-834: stripIPv4Header, THEN ParseMessage on the same mutated
// buffer) end to end, rather than fuzzing ParseMessage in isolation. This
// closes the specific blind spot that fuzzing ParseMessage alone can't see:
// a bug that only manifests from the SPECIFIC byte pattern
// stripIPv4Header's in-place copy(b, b[l:]) produces (e.g. a lingering
// pre-strip byte at the tail that isn't zeroed by the copy, since copy
// never truncates the destination slice length).
func FuzzICMPParseMessageAfterIPv4HeaderStrip(f *testing.F) {
	f.Add(make([]byte, defaultBufLen))
	// A crafted "fake IPv4 header" prefix: version=4, IHL=15 (max, l=60),
	// forcing stripIPv4Header to walk past most of a 32-byte buffer.
	f.Add(append([]byte{0x4f}, make([]byte, defaultBufLen-1)...))

	f.Fuzz(func(t *testing.T, fill []byte) {
		for _, bufLen := range []int{defaultBufLen, darwinUnprivBufLen} {
			b := make([]byte, bufLen)
			n := copy(b, fill)

			strippedN := stripIPv4HeaderPort(n, b)
			// strippedN can legitimately go negative (see doc comment) -- it
			// is never used to reslice b in the real code either, so no
			// clamping is expected or applied here.
			_ = strippedN

			m := callParseMessage(t, protocolICMP, b)
			assertNoAllocationAmplification(t, len(b), m)
		}
	})
}
