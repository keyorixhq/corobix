// fxamacker/cbor v2 — total fuzzing of the exported decode/encode surface.
//
// Oracles are plain functions that take the code under test as arguments, so the
// self-tests at the bottom can hand them a deliberately broken codec and require a
// report (the red proof of each oracle; see TestCBOROraclesCatchPlantedDefects).
package libstotal

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/big"
	"testing"
	"testing/iotest"

	"github.com/fxamacker/cbor/v2"
)

func mustEnc(o cbor.EncOptions) cbor.EncMode {
	m, err := o.EncMode()
	if err != nil {
		panic(err)
	}
	return m
}

func mustDec(o cbor.DecOptions) cbor.DecMode {
	m, err := o.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}

var (
	cborEncCanonical = mustEnc(cbor.CanonicalEncOptions())
	cborEncCTAP2     = mustEnc(cbor.CTAP2EncOptions())
	cborEncCore      = mustEnc(cbor.CoreDetEncOptions())
	cborEncUnsorted  = mustEnc(cbor.PreferredUnsortedEncOptions())
	cborDecDefault   = mustDec(cbor.DecOptions{})
)

// cborSeeds is the seed corpus shared by every cbor target (RFC 8949 appendix A style
// items plus structural edge shapes).
func cborSeeds() [][]byte {
	return [][]byte{
		{0x00}, {0x17}, {0x18, 0x18}, {0x19, 0x03, 0xe8}, {0x1a, 0x00, 0x0f, 0x42, 0x40},
		{0x20}, {0x38, 0x63}, {0xf4}, {0xf5}, {0xf6}, {0xf7},
		{0xf9, 0x3c, 0x00}, {0xf9, 0x7e, 0x00}, {0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a},
		{0x40}, {0x44, 0x01, 0x02, 0x03, 0x04}, {0x60}, {0x64, 0x49, 0x45, 0x54, 0x46},
		{0x80}, {0x83, 0x01, 0x02, 0x03}, {0x82, 0x81, 0x02, 0x82, 0x03, 0x04},
		{0xa0}, {0xa2, 0x01, 0x02, 0x03, 0x04}, {0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x82, 0x02, 0x03},
		{0x9f, 0x01, 0x02, 0xff}, {0xbf, 0x61, 0x61, 0x01, 0xff}, {0x5f, 0x42, 0x01, 0x02, 0x43, 0x03, 0x04, 0x05, 0xff},
		{0xc2, 0x49, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, {0xc3, 0x41, 0x00},
		{0xc1, 0x1a, 0x51, 0x4b, 0x67, 0xb0}, {0xd8, 0x18, 0x45, 0x64, 0x49, 0x45, 0x54, 0x46},
		{0xa4, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f},
		{0xa2, 0x01, 0x01, 0x01, 0x02}, // duplicate map key
		{0x1c},                         // reserved additional info
		{0x9b, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}, // huge declared array length
	}
}

// cborSeedSet registers the shared seeds.
func cborSeedSet(f *testing.F) *seedSet {
	s := &seedSet{f: f}
	for _, b := range cborSeeds() {
		s.add(b)
	}
	for i := 0; i < 256; i++ { // every initial byte: major type x additional info
		s.add([]byte{byte(i)})
	}
	return s
}

// ---- oracles -------------------------------------------------------------------

// hasKeyTie reports whether any map inside v has two keys with identical encodings
// (ties make the relative order of those pairs unspecified, so byte-level oracles are
// outside their domain for such values), or holds a key that cannot be encoded.
func hasKeyTie(v any) bool {
	switch x := v.(type) {
	case map[any]any:
		seen := make(map[string]struct{}, len(x))
		for k, e := range x {
			kb, err := cborEncCanonical.Marshal(k)
			if err != nil {
				return true
			}
			if _, dup := seen[string(kb)]; dup {
				return true
			}
			seen[string(kb)] = struct{}{}
			if hasKeyTie(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if hasKeyTie(e) {
				return true
			}
		}
	case cbor.Tag:
		return hasKeyTie(x.Content)
	}
	return false
}

// oracleDecodeImpliesWellformed: a successful decode of one complete item implies the
// syntax checker accepts the same bytes. Does NOT verify the converse (a well-formed
// item may fail to decode into a given Go type).
func oracleDecodeImpliesWellformed(data []byte, unmarshal func([]byte, any) error, wellformed func([]byte) error) string {
	var v any
	if unmarshal(data, &v) != nil {
		return ""
	}
	if err := wellformed(data); err != nil {
		return fmt.Sprintf("Unmarshal accepted input that Wellformed rejects: %v", err)
	}
	return ""
}

// oracleCanonicalFixpoint: encode(decode(encode(v))) == encode(v) for the canonical
// encoder. Does NOT verify the bytes against the RFC's canonical form, nor values
// whose maps hold keys with identical encodings (skipped, see hasKeyTie).
func oracleCanonicalFixpoint(v any, enc func(any) ([]byte, error), dec func([]byte) (any, error)) string {
	if hasKeyTie(v) {
		return ""
	}
	b1, err := enc(v)
	if err != nil {
		return "" // not encodable in this mode: outside the oracle
	}
	v2, err := dec(b1)
	if err != nil {
		return fmt.Sprintf("canonical output does not decode: %v", err)
	}
	if hasKeyTie(v2) {
		return ""
	}
	b2, err := enc(v2)
	if err != nil {
		return fmt.Sprintf("re-encoding a decoded canonical item failed: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		return fmt.Sprintf("canonical encoding is not a fixpoint: %d vs %d bytes, first difference at offset %d", len(b1), len(b2), firstDiff(b1, b2))
	}
	return ""
}

func firstDiff(a, b []byte) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

// oracleEncodersAgree: the sorted and unsorted encoders (and the stream encoder) may
// order map pairs differently but must decode back to the same value, and the stream
// encoder must emit exactly the bytes of Marshal in the same mode. Does NOT verify
// that any encoder's bytes are minimal.
func oracleEncodersAgree(v any, encs map[string]func(any) ([]byte, error), stream func(any) ([]byte, error), dec func([]byte) (any, error)) string {
	if hasKeyTie(v) {
		return ""
	}
	var want string
	var wantName string
	for name, enc := range encs {
		b, err := enc(v)
		if err != nil {
			continue
		}
		got, err := dec(b)
		if err != nil {
			return fmt.Sprintf("%s output does not decode: %v", name, err)
		}
		if wantName == "" {
			want, wantName = canon(got), name
		} else if canon(got) != want {
			return fmt.Sprintf("encoders disagree: %s and %s decode to different values", wantName, name)
		}
	}
	if stream != nil {
		if sb, err := stream(v); err == nil {
			mb, merr := encs["canonical"](v)
			if merr == nil && !bytes.Equal(sb, mb) {
				return fmt.Sprintf("stream encoder differs from Marshal at offset %d", firstDiff(sb, mb))
			}
		}
	}
	return ""
}

// seqResult is the outcome of reading a byte stream as a sequence of items.
type seqResult struct {
	items []string
	clean bool // ended on a clean item boundary
}

func (s seqResult) String() string { return fmt.Sprintf("clean=%v items=%v", s.clean, s.items) }

const cborMaxSeqItems = 64

func seqByUnmarshalFirst(data []byte) seqResult {
	var r seqResult
	for len(data) > 0 && len(r.items) < cborMaxSeqItems {
		var v any
		rest, err := cborDecDefault.UnmarshalFirst(data, &v)
		if err != nil {
			return r
		}
		r.items = append(r.items, canon(v))
		data = rest
	}
	r.clean = len(data) == 0
	return r
}

func seqByReader(rd io.Reader) seqResult {
	var r seqResult
	dec := cborDecDefault.NewDecoder(rd)
	for len(r.items) < cborMaxSeqItems {
		var v any
		err := dec.Decode(&v)
		if err != nil {
			r.clean = errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF)
			return r
		}
		r.items = append(r.items, canon(v))
	}
	r.clean = true
	return r
}

// oracleChunkInvariance: the same bytes read whole, one byte at a time and in halves
// give the same items and the same clean/not-clean ending; and the reader agrees with
// the in-memory splitter. Does NOT verify error TEXT, only the class (clean end or not).
func oracleChunkInvariance(data []byte, read func(io.Reader) seqResult, inMemory func([]byte) seqResult) string {
	whole := read(bytes.NewReader(data))
	for name, wrap := range map[string]func(io.Reader) io.Reader{
		"one-byte": iotest.OneByteReader,
		"half":     iotest.HalfReader,
		"data-err": iotest.DataErrReader,
	} {
		got := read(wrap(bytes.NewReader(data)))
		if got.String() != whole.String() {
			return fmt.Sprintf("%s reader differs from whole-buffer reader: %s vs %s", name, got, whole)
		}
	}
	if len(whole.items) < cborMaxSeqItems {
		if mem := inMemory(data); mem.String() != whole.String() {
			return fmt.Sprintf("reader differs from in-memory splitter: %s vs %s", whole, mem)
		}
	}
	return ""
}

// oracleRawIdentity: decoding one item into a raw message returns exactly the input
// bytes, and re-encoding the raw message, when the encoder accepts it, returns them
// again. Does NOT verify that the item decodes into any typed value, nor that the
// encoder accepts every raw message the decoder produced.
func oracleRawIdentity(data []byte, unmarshalRaw func([]byte) ([]byte, error), marshalRaw func([]byte) ([]byte, error)) string {
	raw, err := unmarshalRaw(data)
	if err != nil {
		return ""
	}
	if !bytes.Equal(raw, data) {
		return fmt.Sprintf("RawMessage differs from input at offset %d", firstDiff(raw, data))
	}
	out, err := marshalRaw(raw)
	if err != nil {
		// Marshal re-validates tag content that decode into a RawMessage does not
		// look at, so decode-accepts/encode-rejects is an observed asymmetry, not an
		// oracle failure (recorded in the private report).
		return ""
	}
	if !bytes.Equal(out, data) {
		return fmt.Sprintf("marshal of a RawMessage differs at offset %d", firstDiff(out, data))
	}
	return ""
}

// ---- targets -------------------------------------------------------------------

// cborGuarded wires the standard layers around one oracle body: deadline, resource
// budget (calibrated from the seeds) and the oracle verdict, asserted OUTSIDE the
// deadline goroutine so t.Fatal fires on the test goroutine.
func cborGuarded(f *testing.F, dl func(*testing.T, func()), name string, body func(data []byte) string) {
	s := cborSeedSet(f)
	g := newGuard(f, name, s.all, func(b []byte) { _ = body(b) })
	f.Fuzz(func(t *testing.T, data []byte) {
		var verdict string
		c := g.measure(len(data), func() {
			dl(t, func() { verdict = body(data) })
		})
		g.check(t, c)
		if verdict != "" {
			t.Fatalf("%s: %s", name, verdict)
		}
	})
}

// FuzzCBORDecodeAny — decode into `any`; oracle: decode success implies well-formed.
func FuzzCBORDecodeAny(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	cborGuarded(f, dl, "cbor-decode-any", func(data []byte) string {
		return oracleDecodeImpliesWellformed(data, cbor.Unmarshal, cbor.Wellformed)
	})
}

// cborModes is the decode option matrix. Each entry only RESTRICTS the default mode
// (forbids a feature), so its success set must be a subset of the default's and, where
// both succeed, the values must be equal.
var cborModes = []struct {
	name string
	mode cbor.DecMode
}{
	{"indef-forbidden", mustDec(cbor.DecOptions{IndefLength: cbor.IndefLengthForbidden})},
	{"tags-forbidden", mustDec(cbor.DecOptions{TagsMd: cbor.TagsForbidden})},
	{"dupkey-enforced", mustDec(cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF})},
	{"nesting-4", mustDec(cbor.DecOptions{MaxNestedLevels: 4})},
	{"array-8", mustDec(cbor.DecOptions{MaxArrayElements: 16, MaxMapPairs: 16})},
}

// FuzzCBORDecodeOptionMatrix — every restricting option against the default decoder.
// Does NOT verify options that change the decoded representation (IntDec, time, big
// int modes), only restriction-monotonicity.
func FuzzCBORDecodeOptionMatrix(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	cborGuarded(f, dl, "cbor-option-matrix", func(data []byte) string {
		var base any
		baseErr := cborDecDefault.Unmarshal(data, &base)
		for _, m := range cborModes {
			var v any
			err := m.mode.Unmarshal(data, &v)
			if err != nil {
				continue
			}
			if baseErr != nil {
				return fmt.Sprintf("restricted mode %s accepts input the default mode rejects (%v)", m.name, baseErr)
			}
			if canon(v) != canon(base) {
				return fmt.Sprintf("restricted mode %s decodes to a different value than the default", m.name)
			}
		}
		return ""
	})
}

// FuzzCBORRoundTripAny — decode, default Marshal, decode again: equal values.
// Does NOT cover time values (the default encoder writes them untagged, a documented
// lossy conversion) or values with maps whose keys encode identically.
func FuzzCBORRoundTripAny(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	cborGuarded(f, dl, "cbor-roundtrip-any", func(data []byte) string {
		var v1 any
		if cborDecDefault.Unmarshal(data, &v1) != nil || hasKeyTie(v1) || containsLossy(v1) {
			return ""
		}
		b, err := cbor.Marshal(v1)
		if err != nil {
			return ""
		}
		var v2 any
		if err := cborDecDefault.Unmarshal(b, &v2); err != nil {
			return fmt.Sprintf("Marshal output does not decode: %v", err)
		}
		if canon(v1) != canon(v2) {
			return "decode(Marshal(decode(b))) differs from decode(b)"
		}
		return ""
	})
}

// containsLossy reports values whose default re-encoding is documented to change
// their decoded form (time.Time loses its tag, big.Int may narrow to an integer).
func containsLossy(v any) bool {
	switch x := v.(type) {
	case map[any]any:
		for k, e := range x {
			if containsLossy(k) || containsLossy(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if containsLossy(e) {
				return true
			}
		}
	case cbor.Tag:
		return containsLossy(x.Content)
	case big.Int, *big.Int:
		return true
	case fmt.Stringer:
		return true
	}
	return false
}

// FuzzCBORCanonicalIdempotent — canonical fixpoint for the three sorted encoders.
func FuzzCBORCanonicalIdempotent(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	encs := []struct {
		name string
		m    cbor.EncMode
	}{{"canonical", cborEncCanonical}, {"ctap2", cborEncCTAP2}, {"core", cborEncCore}}
	cborGuarded(f, dl, "cbor-canonical-fixpoint", func(data []byte) string {
		var v any
		if cborDecDefault.Unmarshal(data, &v) != nil {
			return ""
		}
		dec := func(b []byte) (any, error) { var x any; err := cborDecDefault.Unmarshal(b, &x); return x, err }
		for _, e := range encs {
			if msg := oracleCanonicalFixpoint(v, e.m.Marshal, dec); msg != "" {
				return e.name + ": " + msg
			}
		}
		return ""
	})
}

// FuzzCBOREncodersDifferential — sorted vs unsorted vs stream encoders.
func FuzzCBOREncodersDifferential(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	cborGuarded(f, dl, "cbor-encoders-differential", func(data []byte) string {
		var v any
		if cborDecDefault.Unmarshal(data, &v) != nil {
			return ""
		}
		encs := map[string]func(any) ([]byte, error){
			"canonical": cborEncCanonical.Marshal, "ctap2": cborEncCTAP2.Marshal,
			"core": cborEncCore.Marshal, "unsorted": cborEncUnsorted.Marshal,
		}
		stream := func(x any) ([]byte, error) {
			var buf bytes.Buffer
			err := cborEncCanonical.NewEncoder(&buf).Encode(x)
			return buf.Bytes(), err
		}
		dec := func(b []byte) (any, error) { var x any; err := cborDecDefault.Unmarshal(b, &x); return x, err }
		return oracleEncodersAgree(v, encs, stream, dec)
	})
}

// FuzzCBORStreamDecoder — chunk invariance of the stream decoder.
func FuzzCBORStreamDecoder(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	cborGuarded(f, dl, "cbor-stream-decoder", func(data []byte) string {
		return oracleChunkInvariance(data, seqByReader, seqByUnmarshalFirst)
	})
}

// FuzzCBORDiagnose — diagnostic notation must never be produced for input the syntax
// checker rejects. Does NOT verify the notation text.
func FuzzCBORDiagnose(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	cborGuarded(f, dl, "cbor-diagnose", func(data []byte) string {
		if _, err := cbor.Diagnose(data); err != nil {
			return ""
		}
		if err := cbor.Wellformed(data); err != nil {
			return fmt.Sprintf("Diagnose accepted input that Wellformed rejects: %v", err)
		}
		return ""
	})
}

// cborShape exercises struct decoding: integer keys, to-array, byte arrays, pointers,
// big integers and interface fields.
type cborShape struct {
	A int64              `cbor:"1,keyasint,omitempty"`
	B string             `cbor:"b"`
	C []byte             `cbor:"c"`
	D map[string]uint16  `cbor:"d"`
	G [4]byte            `cbor:"g"`
	H float32            `cbor:"h"`
	J *big.Int           `cbor:"j"`
	F any                `cbor:"f"`
	K map[uint8][]string `cbor:"k"`
}

type cborArrayShape struct {
	_ struct{} `cbor:",toarray"`
	X uint32
	Y []int16
	Z *cborShape
}

// FuzzCBORStructDecode — decode into structs; a decoded struct re-encodes to bytes
// that decode to a struct that re-encodes to the same bytes. Does NOT verify
// field-by-field equality with the input.
func FuzzCBORStructDecode(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	cborGuarded(f, dl, "cbor-struct-decode", func(data []byte) string {
		var s cborShape
		if cborDecDefault.Unmarshal(data, &s) == nil && !hasKeyTie(s.F) {
			if msg := oracleCanonicalFixpoint(s, cborEncCanonical.Marshal, func(b []byte) (any, error) {
				var x cborShape
				err := cborDecDefault.Unmarshal(b, &x)
				return x, err
			}); msg != "" {
				return "struct: " + msg
			}
		}
		var a cborArrayShape
		if cborDecDefault.Unmarshal(data, &a) == nil && (a.Z == nil || !hasKeyTie(a.Z.F)) {
			if msg := oracleCanonicalFixpoint(a, cborEncCanonical.Marshal, func(b []byte) (any, error) {
				var x cborArrayShape
				err := cborDecDefault.Unmarshal(b, &x)
				return x, err
			}); msg != "" {
				return "toarray struct: " + msg
			}
		}
		return ""
	})
}

// FuzzCBORRawMessage — RawMessage identity.
func FuzzCBORRawMessage(f *testing.F) {
	dl := func(t *testing.T, fn func()) { withinDeadline(t, fn) }
	cborGuarded(f, dl, "cbor-rawmessage", func(data []byte) string {
		return oracleRawIdentity(data,
			func(b []byte) ([]byte, error) {
				var r cbor.RawMessage
				err := cborDecDefault.Unmarshal(b, &r)
				return r, err
			},
			func(r []byte) ([]byte, error) { return cborEncUnsorted.Marshal(cbor.RawMessage(r)) })
	})
}

// ---- bounded work --------------------------------------------------------------

// cborShapeFamilies build inputs of a given size n whose work should grow linearly.
var cborShapeFamilies = map[string]func(n int) []byte{
	"flat-array": func(n int) []byte { return append(cborHeader(0x80, n), bytes.Repeat([]byte{0x01}, n)...) },
	"flat-map": func(n int) []byte {
		var b bytes.Buffer
		b.Write(cborHeader(0xa0, n))
		for i := 0; i < n; i++ {
			b.Write(cborHeader(0x00, i))
			b.WriteByte(0x01)
		}
		return b.Bytes()
	},
	"indef-bytes": func(n int) []byte {
		b := []byte{0x5f}
		for i := 0; i < n; i++ {
			b = append(b, 0x41, 0x61)
		}
		return append(b, 0xff)
	},
	"nested-array": func(n int) []byte { return append(bytes.Repeat([]byte{0x81}, n), 0x00) },
	"huge-declared-length": func(n int) []byte {
		return append([]byte{0x9b, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff}, bytes.Repeat([]byte{0x01}, n)...)
	},
}

func cborHeader(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major | byte(n)}
	case n < 1<<16:
		return []byte{major | 25, byte(n >> 8), byte(n)}
	default:
		return []byte{major | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

// TestCBORBoundedWork — allocation must not grow faster than linearly in input size.
// Budget is calibrated on small inputs of the same family and checked at 16x and 64x.
// Does NOT bound wall time (advisory on shared hosts) or CPU.
func TestCBORBoundedWork(t *testing.T) {
	for name, build := range cborShapeFamilies {
		t.Run(name, func(t *testing.T) {
			run := func(b []byte) { var v any; _ = cborDecDefault.Unmarshal(b, &v) }
			var seeds [][]byte
			for _, n := range []int{512, 1024, 2048} { // sizes where per-item cost has settled
				seeds = append(seeds, build(n))
			}
			g := newGuard(t, "cbor-bounded-"+name, seeds, run)
			for _, n := range []int{8192, 16384} {
				in := build(n)
				c := g.measure(len(in), func() { run(in) })
				g.check(t, c)
			}
		})
	}
}

// ---- oracle self-tests (red proof) -----------------------------------------------

// TestCBOROraclesCatchPlantedDefects hands every oracle a broken codec and requires a
// report, then the real codec and requires silence. A planted defect that passes means
// the oracle is vacuous.
func TestCBOROraclesCatchPlantedDefects(t *testing.T) {
	good := map[string]any{"a": uint64(1), "b": []any{uint64(2), "x"}}
	dec := func(b []byte) (any, error) { var x any; err := cborDecDefault.Unmarshal(b, &x); return x, err }
	enc := cborEncCanonical.Marshal

	t.Run("decode-implies-wellformed", func(t *testing.T) {
		in := []byte{0x1c} // reserved additional info: not well-formed
		lax := func(b []byte, v any) error { return nil }
		if oracleDecodeImpliesWellformed(in, lax, cbor.Wellformed) == "" {
			t.Fatal("a decoder that accepts ill-formed input was not reported")
		}
		if msg := oracleDecodeImpliesWellformed([]byte{0x01}, cbor.Unmarshal, cbor.Wellformed); msg != "" {
			t.Fatalf("real codec reported: %s", msg)
		}
	})
	t.Run("canonical-fixpoint", func(t *testing.T) {
		n := 0
		flaky := func(v any) ([]byte, error) {
			n++
			b, err := enc(v)
			b = append([]byte(nil), b...)
			b[len(b)-1] ^= byte(n)
			return b, err
		}
		if oracleCanonicalFixpoint(good, flaky, dec) == "" {
			t.Fatal("a non-deterministic encoder was not reported")
		}
		if msg := oracleCanonicalFixpoint(good, enc, dec); msg != "" {
			t.Fatalf("real codec reported: %s", msg)
		}
	})
	t.Run("encoders-agree", func(t *testing.T) {
		wrong := func(v any) ([]byte, error) { return []byte{0x01}, nil }
		encs := map[string]func(any) ([]byte, error){"canonical": enc, "broken": wrong}
		if oracleEncodersAgree(good, encs, nil, dec) == "" {
			t.Fatal("an encoder that changes the value was not reported")
		}
		okEncs := map[string]func(any) ([]byte, error){"canonical": enc, "unsorted": cborEncUnsorted.Marshal}
		if msg := oracleEncodersAgree(good, okEncs, nil, dec); msg != "" {
			t.Fatalf("real encoders reported: %s", msg)
		}
	})
	t.Run("chunk-invariance", func(t *testing.T) {
		data := []byte{0x01, 0x02, 0x03}
		drops := func(rd io.Reader) seqResult { // loses an item when the reader is not whole
			b, _ := io.ReadAll(iotest.OneByteReader(rd))
			r := seqByUnmarshalFirst(b)
			if _, ok := rd.(*bytes.Reader); !ok && len(r.items) > 1 {
				r.items = r.items[:1]
			}
			return r
		}
		if oracleChunkInvariance(data, drops, seqByUnmarshalFirst) == "" {
			t.Fatal("a reader whose result depends on chunking was not reported")
		}
		if msg := oracleChunkInvariance(data, seqByReader, seqByUnmarshalFirst); msg != "" {
			t.Fatalf("real decoder reported: %s", msg)
		}
	})
	t.Run("raw-identity", func(t *testing.T) {
		in := []byte{0x82, 0x01, 0x02}
		mangle := func(b []byte) ([]byte, error) { return append([]byte(nil), b[:len(b)-1]...), nil }
		id := func(b []byte) ([]byte, error) { return b, nil }
		if oracleRawIdentity(in, mangle, func([]byte) ([]byte, error) { return in, nil }) == "" {
			t.Fatal("a RawMessage that drops a byte was not reported")
		}
		if oracleRawIdentity(in, id, mangle) == "" {
			t.Fatal("a RawMessage marshal that drops a byte was not reported")
		}
		if msg := oracleRawIdentity(in, id, id); msg != "" {
			t.Fatalf("identity codec reported: %s", msg)
		}
	})
	t.Run("bounded-work", func(t *testing.T) {
		quadratic := func(b []byte) { sinkAlloc(len(b) * len(b)) }
		linear := func(b []byte) { sinkAlloc(64 * len(b)) }
		var seeds [][]byte
		for _, n := range []int{64, 128, 256} {
			seeds = append(seeds, cborShapeFamilies["flat-array"](n))
		}
		for name, run := range map[string]func([]byte){"linear": linear, "quadratic": quadratic} {
			g := newGuard(t, "planted-"+name, seeds, func(b []byte) { linear(b) })
			in := cborShapeFamilies["flat-array"](16384)
			c := g.measure(len(in), func() { run(in) })
			var fired bool
			g.budget.Check(func(string, ...any) { fired = true }, c)
			if (name == "quadratic") != fired {
				t.Fatalf("%s allocation: guard fired=%v", name, fired)
			}
		}
	})
}
