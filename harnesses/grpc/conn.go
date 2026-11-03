package fuzzgrpc

import (
	"fmt"
	"net"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// clientPreface is the fixed HTTP/2 connection preface every client must
// send first (RFC 7540 §3.5).
const clientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// validHeaderBlock returns a correctly HPACK-encoded header block carrying
// the pseudo-headers and content-type every real gRPC request needs to reach
// a handler, plus (if withAuth) the bearer token authInterceptor accepts.
// Used as the HEADERS frame payload when the fuzz target under test is the
// gRPC message-framing parser (FuzzGRPCMessageFraming), so that fuzzed bytes
// land exactly on the DATA frame / gRPC length-prefix, not on header parsing.
func validHeaderBlock(withAuth bool) []byte {
	var buf []byte
	enc := hpack.NewEncoder(sliceWriter{&buf})
	fields := []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "http"},
		{Name: ":path", Value: fullMethod},
		{Name: ":authority", Value: "localhost"},
		{Name: "content-type", Value: "application/grpc"},
		{Name: "te", Value: "trailers"},
	}
	if withAuth {
		fields = append(fields, hpack.HeaderField{Name: "authorization", Value: "Bearer valid-token"})
	}
	for _, f := range fields {
		_ = enc.WriteField(f)
	}
	return buf
}

// sliceWriter adapts a *[]byte to io.Writer for hpack.NewEncoder.
type sliceWriter struct{ buf *[]byte }

func (w sliceWriter) Write(p []byte) (int, error) {
	*w.buf = append(*w.buf, p...)
	return len(p), nil
}

// grpcMessage builds a valid length-prefixed gRPC message frame
// ([1-byte flag][4-byte BE length][body]) around body, with a fresh
// (uncompressed) flag — the well-formed shape FuzzGRPCMessageFraming's seeds
// start from before mutation.
func grpcMessage(body []byte) []byte {
	out := make([]byte, 5+len(body))
	out[0] = 0 // compressionNone
	l := uint32(len(body))
	out[1] = byte(l >> 24)
	out[2] = byte(l >> 16)
	out[3] = byte(l >> 8)
	out[4] = byte(l)
	copy(out[5:], body)
	return out
}

// sendRawStream opens a brand-new connection via dial (an in-memory
// bufconn.Listener.Dial in every caller in this package — see
// newHarnessServer's doc comment for why this must never be a real TCP
// dial), performs the
// HTTP/2 client preface + an (empty) SETTINGS frame, sends one HEADERS frame
// (headerBlock, taken as-is — this is where a fuzz target aims malformed
// HPACK bytes) followed by one END_STREAM DATA frame (dataPayload — this is
// where a fuzz target aims malformed gRPC message framing), then drains
// whatever the server sends back until either the stream ends or
// readDeadline elapses. It never blocks past readDeadline and never panics
// on a malformed response — a hang here would itself be a finding (resource
// exhaustion / DoS on the server, or on this harness itself if the server
// never closes the stream), which is why every operation is deadlined.
//
// Deliberately uses golang.org/x/net/http2.Framer (the same framer grpc-go's
// own internal/transport uses) for the OUTER HTTP/2 frame boundaries, so the
// HTTP/2-level length field is always accurate — the fuzzed bytes are
// entirely inside the frame *payloads* (the HPACK block and the gRPC
// message), never in the HTTP/2 frame header's own length field. This
// matches the task's framing: HTTP/2 itself already reassembles frames
// correctly; the interesting mismatches are one layer up (gRPC's own
// length-prefix inside the reassembled byte stream) and inside HPACK
// (declared-vs-actual compressed/decompressed sizes).
func sendRawStream(dial func() (net.Conn, error), headerBlock, dataPayload []byte, readDeadline time.Duration) error {
	conn, err := dial()
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	deadline := time.Now().Add(readDeadline)
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write([]byte(clientPreface)); err != nil {
		return fmt.Errorf("write preface: %w", err)
	}

	fr := http2.NewFramer(conn, conn)
	fr.MaxHeaderListSize = 32 << 20 // don't let our OWN framer reject a large fuzzed block before it reaches the server

	if err := fr.WriteSettings(); err != nil {
		return fmt.Errorf("write settings: %w", err)
	}

	const streamID = 1
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: headerBlock,
		EndStream:     false,
		EndHeaders:    true,
	}); err != nil {
		return fmt.Errorf("write headers: %w", err)
	}

	if err := fr.WriteData(streamID, true, dataPayload); err != nil {
		return fmt.Errorf("write data: %w", err)
	}

	// Drain frames (responses, RST_STREAM, GOAWAY, errors) until the stream
	// visibly ends, the deadline elapses, or the connection closes. We don't
	// assert on the CONTENTS of the response here — grpc-go is free to
	// answer with any well-formed status — only that reading never panics
	// and the loop terminates promptly.
	//
	// Stopping as soon as StreamEnded() is seen (rather than always
	// consuming the full readDeadline) matters for fuzzing THROUGHPUT: a
	// bufconn connection stays open after one RPC completes (grpc-go keeps
	// connections alive for reuse, exactly as it would over real TCP), so
	// without this the loop would block on the deadline on EVERY iteration
	// waiting for a 5th/6th/... frame that will never arrive, capping
	// execs/sec at roughly 1/readDeadline regardless of how fast the server
	// actually responds.
	for {
		if time.Now().After(deadline) {
			return nil
		}
		frame, err := fr.ReadFrame()
		if err != nil {
			// EOF / closed / deadline exceeded / frame parse error are all
			// unremarkable ends to this loop for fuzzing purposes.
			return nil
		}
		switch f := frame.(type) {
		case *http2.DataFrame:
			if f.StreamEnded() {
				return nil
			}
		case *http2.HeadersFrame:
			if f.StreamEnded() {
				return nil
			}
		case *http2.RSTStreamFrame:
			return nil
		case *http2.GoAwayFrame:
			return nil
		}
	}
}
