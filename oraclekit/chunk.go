package oraclekit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"reflect"
	"testing/iotest"
)

// ErrInjected is the error returned by the fault-injecting readers and
// writers of this package.
var ErrInjected = errors.New("oraclekit: injected I/O error")

// ChunkOpts tunes ChunkInvariance. The zero value is usable.
type ChunkOpts[T any] struct {
	// Equal compares decoded values. Default reflect.DeepEqual.
	Equal func(a, b T) bool
	// Classify maps an error to a class; two errors agree when classes are
	// equal. Default: io.EOF, io.ErrUnexpectedEOF and everything else are
	// three classes ("eof", "unexpected-eof", "error"), so a decoder that
	// reports "unexpected EOF" on one chunking and "syntax error" on another
	// is flagged.
	Classify func(error) string
	// Seed for the random-chunk reader; Chunks is how many random-chunk
	// schedules to try (default 3).
	Seed   int64
	Chunks int
	// RequireSentinel demands that a failure under an error-after-N reader
	// wraps ErrInjected (errors.Is). Off by default because many decoders
	// legitimately re-wrap without %w.
	RequireSentinel bool
	// Cuts lists the N values for the error-after-N reader; default 0, 1,
	// len/2 and len-1 (those that are < len(data)).
	Cuts []int
}

func defaultClassify(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected-eof"
	}
	return "error"
}

// RandomChunkReader returns a reader that serves data in chunks of random
// size between 1 and 16 bytes (a deterministic schedule from seed).
func RandomChunkReader(data []byte, seed int64) io.Reader {
	return &randChunk{r: bytes.NewReader(data), rng: rand.New(rand.NewSource(seed))}
}

type randChunk struct {
	r   *bytes.Reader
	rng *rand.Rand
}

func (c *randChunk) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := 1 + c.rng.Intn(16)
	if n > len(p) {
		n = len(p)
	}
	return c.r.Read(p[:n])
}

// ErrorAfterReader serves the first n bytes of data and then returns err
// (ErrInjected if nil) instead of io.EOF. If n >= len(data) all data is
// served and then err is returned.
func ErrorAfterReader(data []byte, n int, err error) io.Reader {
	if err == nil {
		err = ErrInjected
	}
	if n > len(data) {
		n = len(data)
	}
	return io.MultiReader(bytes.NewReader(data[:n]), iotest.ErrReader(err))
}

// ChunkInvariance decodes data through a whole-buffer reader, a one-byte
// reader, a half reader, and several random-chunk readers and requires the
// same value, or the same error class, from all of them. It then decodes
// through error-after-N readers: success is accepted only if the value equals
// the whole-buffer value (the decoder needed fewer than N bytes); success with
// any other value, or success where the whole buffer fails, is "success with
// partial data".
//
// It does NOT verify that the whole-buffer result is right, it does not check
// that trailing bytes are left unread (decoders that read ahead are fine), and
// it cannot see decoders that read the reader from another goroutine. Decoders
// that legitimately depend on read sizes (for example ones that treat a short
// read as end of message, as a datagram socket would) are a false-positive
// class: wire them through a bufio.Reader or io.ReadFull wrapper first.
func ChunkInvariance[T any](dec func(io.Reader) (T, error), data []byte, o ChunkOpts[T]) error {
	eq := o.Equal
	if eq == nil {
		eq = func(a, b T) bool { return reflect.DeepEqual(a, b) }
	}
	cl := o.Classify
	if cl == nil {
		cl = defaultClassify
	}
	nchunks := o.Chunks
	if nchunks <= 0 {
		nchunks = 3
	}
	ref, refErr := dec(bytes.NewReader(data))
	type variant struct {
		name string
		r    io.Reader
	}
	vs := []variant{
		{"one-byte", iotest.OneByteReader(bytes.NewReader(data))},
		{"half", iotest.HalfReader(bytes.NewReader(data))},
	}
	for i := 0; i < nchunks; i++ {
		vs = append(vs, variant{fmt.Sprintf("random-chunk[%d]", i), RandomChunkReader(data, o.Seed+int64(i))})
	}
	for _, v := range vs {
		got, err := dec(v.r)
		switch {
		case refErr == nil && err == nil:
			if !eq(ref, got) {
				return fmt.Errorf("chunk: %s reader decoded a different value than whole-buffer (len %d)", v.name, len(data))
			}
		case refErr != nil && err != nil:
			if cl(refErr) != cl(err) {
				return fmt.Errorf("chunk: %s reader error class %q, whole-buffer %q (len %d)", v.name, cl(err), cl(refErr), len(data))
			}
		default:
			return fmt.Errorf("chunk: %s reader err=%v but whole-buffer err=%v (len %d)", v.name, err != nil, refErr != nil, len(data))
		}
	}
	cuts := o.Cuts
	if cuts == nil {
		cuts = []int{0, 1, len(data) / 2, len(data) - 1}
	}
	seen := map[int]bool{}
	for _, n := range cuts {
		if n < 0 || n >= len(data) || seen[n] {
			continue
		}
		seen[n] = true
		got, err := dec(ErrorAfterReader(data, n, ErrInjected))
		if err == nil {
			if refErr != nil {
				return fmt.Errorf("chunk: error-after-%d reader succeeded but whole-buffer fails (len %d): success with partial data", n, len(data))
			}
			if !eq(ref, got) {
				return fmt.Errorf("chunk: error-after-%d reader succeeded with a value different from whole-buffer (len %d): success with partial data", n, len(data))
			}
			continue
		}
		if o.RequireSentinel && !errors.Is(err, ErrInjected) {
			return fmt.Errorf("chunk: error-after-%d reader failed without wrapping the injected error: %v", n, err)
		}
	}
	return nil
}

// ShortWriter accepts at most Max bytes per Write call. By default it follows
// the io.Writer contract for a short write: it returns the short count together
// with io.ErrShortWrite. With Silent set it returns the short count and a nil
// error, which violates the contract on purpose (a probe for callers that
// ignore the count).
type ShortWriter struct {
	W      io.Writer
	Max    int
	Silent bool
}

func (s *ShortWriter) Write(p []byte) (int, error) {
	if s.Max <= 0 {
		s.Max = 1
	}
	if len(p) > s.Max {
		n, err := s.W.Write(p[:s.Max])
		if err == nil && !s.Silent {
			err = io.ErrShortWrite
		}
		return n, err
	}
	return s.W.Write(p)
}

// ErrorAfterWriter writes up to N bytes to W, then fails every call with
// ErrInjected. The call that crosses the limit writes the allowed prefix and
// returns that count with the error.
type ErrorAfterWriter struct {
	W io.Writer
	N int
}

func (e *ErrorAfterWriter) Write(p []byte) (int, error) {
	if e.N <= 0 {
		return 0, ErrInjected
	}
	if len(p) > e.N {
		n, _ := e.W.Write(p[:e.N])
		e.N = 0
		return n, ErrInjected
	}
	n, err := e.W.Write(p)
	e.N -= n
	return n, err
}

// WriterFaults runs enc against a good writer to learn the output, then
// against (1) a ShortWriter that cuts every write to 1 byte and reports
// io.ErrShortWrite as the io.Writer contract requires, and (2)
// ErrorAfterWriters at N = 0, 1, total/2, total-1. Requirements: with the
// ShortWriter enc must either return an error or have delivered the complete
// output (a looping writer); with an ErrorAfterWriter that cut the output
// short enc must return a non-nil error. A nil error with truncated output is
// a swallowed write error.
//
// It does NOT check that the error mentions ErrInjected, that no partial
// bytes were written beyond the failure, or that enc is deterministic. Encoders
// that buffer and flush only on Close need the caller to include the
// Close/Flush call inside enc, otherwise the oracle sees no writes and
// (correctly) skips; that is a false-negative class, not a defect. Writers that
// break the io.Writer contract are not tested here, see WriterFaultsSilentShort.
func WriterFaults(enc func(io.Writer) error) error {
	return writerFaults(enc, false)
}

// WriterFaultsSilentShort is WriterFaults with a ShortWriter that reports the
// short count and a nil error, violating the io.Writer contract. A failure here
// means the encoder ignores the byte count returned by Write: HARDENING at
// most, because a conforming writer never behaves like this. Use it as a
// separate, non-gating probe.
func WriterFaultsSilentShort(enc func(io.Writer) error) error {
	return writerFaults(enc, true)
}

func writerFaults(enc func(io.Writer) error, silent bool) error {
	var good bytes.Buffer
	if err := enc(&good); err != nil {
		return nil // nothing to compare against; not this oracle's job
	}
	total := good.Len()
	if total == 0 {
		return nil
	}
	var sink bytes.Buffer
	err := enc(&ShortWriter{W: &sink, Max: 1, Silent: silent})
	if err == nil && !bytes.Equal(sink.Bytes(), good.Bytes()) {
		return fmt.Errorf("writer: short-writing writer lost data without an error (delivered %d of %d bytes)", sink.Len(), total)
	}
	seen := map[int]bool{}
	for _, n := range []int{0, 1, total / 2, total - 1} {
		if n < 0 || n >= total || seen[n] {
			continue
		}
		seen[n] = true
		var s bytes.Buffer
		err := enc(&ErrorAfterWriter{W: &s, N: n})
		if err == nil {
			return fmt.Errorf("writer: error-after-%d writer cut output at %d of %d bytes but the encoder returned nil", n, s.Len(), total)
		}
	}
	return nil
}
