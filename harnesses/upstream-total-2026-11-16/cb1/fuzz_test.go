// Copyright (c) Faye Amacker. All rights reserved.
// Licensed under the MIT License. See LICENSE in the project root for license information.

package cbor

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"
)

// fuzzSeeds are small, hand-written CBOR data items covering every major type
// and several format features (indefinite length, tags, simple values, floats,
// nested containers). They seed every fuzz target in this file so the engine
// starts from valid, structurally diverse inputs rather than from noise.
var fuzzSeeds = []string{
	"00",                     // unsigned 0
	"17",                     // unsigned 23
	"1818",                   // unsigned 24
	"1903e8",                 // unsigned 1000
	"1a000f4240",             // unsigned 1000000
	"1bffffffffffffffff",     // unsigned max uint64
	"20",                     // negative -1
	"3903e7",                 // negative -1000
	"3bffffffffffffffff",     // negative, bignum-ish boundary
	"40",                     // empty byte string
	"4401020304",             // byte string h'01020304'
	"60",                     // empty text string
	"6161",                   // text string "a"
	"6449455446",             // text string "IETF"
	"80",                     // empty array
	"83010203",               // array [1,2,3]
	"8301820203820405",       // nested array [1,[2,3],[4,5]]
	"a0",                     // empty map
	"a201020304",             // map {1:2,3:4}
	"a26161016162820203",     // map {"a":1,"b":[2,3]}
	"5f42010243030405ff",     // indefinite byte string
	"7f657374726561646d696e67ff", // indefinite text string "streaming"
	"9fff",                   // indefinite empty array
	"9f018202039f0405ffff",   // indefinite nested array
	"bf61610161629f0203ffff", // indefinite map
	"c074323031332d30332d32315432303a30343a30305a", // tag 0 date/time text
	"c11a514b67b0",           // tag 1 epoch time
	"c249010000000000000000", // tag 2 bignum
	"c349010000000000000000", // tag 3 negative bignum
	"d74401020304",           // tag 23 (expected base16)
	"d818456449455446",       // tag 24 (encoded CBOR)
	"d82076687474703a2f2f7777772e6578616d706c652e636f6d", // tag 32 URI
	"f4",             // false
	"f5",             // true
	"f6",             // null
	"f7",             // undefined
	"f0",             // simple value 16
	"f8ff",           // simple value 255
	"f90000",         // float16 0.0
	"f93c00",         // float16 1.0
	"f97e00",         // float16 NaN
	"f97c00",         // float16 +Inf
	"fa47c35000",     // float32 100000.0
	"fb3ff199999999999a", // float64 1.1
	"fb7ff8000000000000", // float64 NaN
	"d9d9f7f6",           // tag 55799 (self-describe) + null
	"",                   // empty input
	"ff",                 // lone break (ill-formed)
	"1c",                 // reserved additional info (ill-formed)
	"18",                 // truncated head (ill-formed)
}

func addFuzzSeeds(f *testing.F) {
	f.Helper()
	for _, s := range fuzzSeeds {
		f.Add(mustHexDecode(s))
	}
}

// idempotentEncMode is a deterministic encoding mode (Core Deterministic
// Encoding per RFC 8949 Section 4.2.1) used for round-trip idempotence checks:
// map key order and float widths are fully determined by the value, so equal
// values always produce equal bytes.
var idempotentEncMode = func() EncMode {
	em, err := CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return em
}()

// strictDupMode rejects CBOR maps with duplicate keys. It is used to detect the
// known key-encoding-collision class (see Finding F2 in the report): when a
// map[any]any holds two keys whose CBOR encodings collide under a deterministic
// encoder (e.g. integer 0 and time.Time at epoch 0, which both encode to the
// integer 0), the re-encoding is a map with duplicate keys and decode is no
// longer injective. That non-idempotence is a real encoder defect, reported
// separately; the idempotence equality below is skipped for exactly that class
// so the fuzzer keeps exploring other behavior instead of re-reporting F2.
var strictDupMode = func() DecMode {
	dm, err := DecOptions{DupMapKey: DupMapKeyEnforcedAPF}.DecMode()
	if err != nil {
		panic(err)
	}
	return dm
}()

// FuzzUnmarshal exercises the top-level Unmarshal entry point and its core
// invariants:
//
//	(1) no panic/hang/fatal for any input (universal oracle);
//	(2) consistency with Wellformed: a successful Unmarshal into any implies
//	    the input is well-formed with no trailing data;
//	(3) encode idempotence: re-encoding a decoded value with a deterministic
//	    mode is a fixed point (Marshal(decode(Marshal(decode(b)))) is stable);
//	(4) a freshly produced encoding is always itself well-formed.
//
// It does NOT verify: decoded Go values equal any particular expected value
// (there is no reference decoder here), behavior of non-default DecModes
// (see FuzzDecModeMatrix), or allocation bounds (see TestDecodeAllocBounded).
// The idempotence equality is intentionally skipped for the known
// key-encoding-collision class (Finding F2); see strictDupMode.
func FuzzUnmarshal(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		var v any
		err := Unmarshal(data, &v)
		if err != nil {
			// Decoding may legitimately fail; the universal oracle (no panic)
			// is already satisfied by reaching this point. Nothing else to check.
			return
		}

		// (2) Unmarshal success into any requires a well-formed item with no
		// extraneous trailing bytes (Unmarshal uses wellformed(allowExtra=false)).
		if werr := Wellformed(data); werr != nil {
			t.Fatalf("Unmarshal succeeded but Wellformed failed: %v\ninput=%x", werr, data)
		}

		// (3)/(4) Round-trip idempotence with a deterministic encoder.
		m1, err := idempotentEncMode.Marshal(v)
		if err != nil {
			// A value we just decoded could not be re-encoded. This is not a
			// panic, but it is an asymmetry worth surfacing during triage.
			t.Fatalf("decoded value not re-encodable: %v\ninput=%x", err, data)
		}
		if werr := Wellformed(m1); werr != nil {
			t.Fatalf("Marshal output is not well-formed: %v\ninput=%x enc=%x", werr, data, m1)
		}
		// Known key-encoding-collision class (Finding F2): if the deterministic
		// re-encoding itself contains duplicate map keys, decode is not
		// injective and idempotence legitimately does not hold. Skip the
		// equality for that class only (well-formedness was already asserted).
		var dupProbe any
		if err := strictDupMode.Unmarshal(m1, &dupProbe); err != nil {
			var dup *DupMapKeyError
			if errors.As(err, &dup) {
				return
			}
		}
		var v2 any
		if err := Unmarshal(m1, &v2); err != nil {
			t.Fatalf("re-decode of own encoding failed: %v\ninput=%x enc=%x", err, data, m1)
		}
		m2, err := idempotentEncMode.Marshal(v2)
		if err != nil {
			t.Fatalf("re-encode failed: %v\ninput=%x enc=%x", err, data, m1)
		}
		if !bytes.Equal(m1, m2) {
			t.Fatalf("encoding not idempotent:\ninput=%x\nm1=%x\nm2=%x", data, m1, m2)
		}
	})
}

// FuzzWellformed exercises the wellformedness checkers and their relationship
// with the streaming decoder:
//
//	(1) no panic;
//	(2) Valid and Wellformed agree on error-state (Valid is a documented alias);
//	(3) if data is well-formed, Decoder.Skip consumes exactly one item with no
//	    error, NumBytesRead == len(data), and a subsequent Skip reports io.EOF;
//	(4) if RawMessage capture succeeds, the captured item is well-formed,
//	    bounded by the input length, and the capture is idempotent.
//
// It does NOT verify: that RawMessage is byte-identical to the input — the
// decoder intentionally strips the self-describe tag 55799 (RFC 8949 §3.4.6),
// so RawMessage may be shorter than the input; nor that non-well-formed inputs
// are rejected for the "right" reason, nor limit-option variations (see
// FuzzDecModeMatrix).
func FuzzWellformed(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		verr := Valid(data)   //nolint:staticcheck // intentionally testing the deprecated alias
		werr := Wellformed(data)
		if (verr == nil) != (werr == nil) {
			t.Fatalf("Valid/Wellformed disagree: Valid=%v Wellformed=%v\ninput=%x", verr, werr, data)
		}
		if werr != nil {
			return
		}

		// (3) Decoder.Skip is structural (wellformedSyntaxMode), so a
		// well-formed item must be skippable with no error, consuming exactly
		// len(data) bytes, and a subsequent Skip must report io.EOF.
		//
		// NOTE: we use Skip, not Decode, deliberately. Well-formedness is a
		// structural property; Decode additionally applies semantic checks
		// (e.g. the default UTF8RejectInvalid, or tag-0/1 content validation),
		// so Wellformed==nil does NOT imply Decode==nil (a well-formed text
		// string may hold invalid UTF-8). Byte accounting belongs to Skip.
		dec := NewDecoder(bytes.NewReader(data))
		if err := dec.Skip(); err != nil {
			t.Fatalf("Decoder.Skip failed on well-formed input: %v\ninput=%x", err, data)
		}
		if n := dec.NumBytesRead(); n != len(data) {
			t.Fatalf("NumBytesRead=%d want %d\ninput=%x", n, len(data), data)
		}
		if err := dec.Skip(); !errors.Is(err, io.EOF) {
			t.Fatalf("second Skip = %v, want io.EOF\ninput=%x", err, data)
		}

		// (4) If RawMessage capture succeeds, the captured item is well-formed,
		// bounded, and the capture is idempotent.
		//
		// NOTE: capture is attempted but not required to succeed. Decoding into
		// RawMessage still runs the decoder's built-in tag-content validation
		// (tags 0/1/2/3), so a structurally well-formed item such as tag-0 over
		// a non-text value (e.g. c0 3830 = 0(-49)) is rejected even though
		// Wellformed accepts it. Well-formedness is structural; RawMessage
		// decode is semantic for built-in tags.
		var raw RawMessage
		if err := Unmarshal(data, &raw); err != nil {
			return
		}
		if len(raw) == 0 {
			t.Fatalf("RawMessage is empty for well-formed input=%x", data)
		}
		if werr := Wellformed(raw); werr != nil {
			t.Fatalf("captured RawMessage is not well-formed: %v\nraw=%x input=%x", werr, []byte(raw), data)
		}
		if len(raw) > len(data) {
			t.Fatalf("RawMessage longer than input: raw=%x input=%x", []byte(raw), data)
		}
		var raw2 RawMessage
		if err := Unmarshal(raw, &raw2); err != nil {
			t.Fatalf("Unmarshal of captured RawMessage failed: %v\nraw=%x", err, []byte(raw))
		}
		if !bytes.Equal(raw, raw2) {
			t.Fatalf("RawMessage capture not idempotent:\nraw =%x\nraw2=%x\ninput=%x", []byte(raw), []byte(raw2), data)
		}
	})
}

// FuzzUnmarshalFirst exercises UnmarshalFirst / DiagnoseFirst rest accounting:
//
//	(1) no panic;
//	(2) the returned rest is a true suffix of the input (len(rest) <= len(data));
//	(3) the consumed prefix is itself well-formed;
//	(4) DiagnoseFirst and UnmarshalFirst consume the same number of bytes.
//
// It does NOT verify the textual content of diagnostic notation.
func FuzzUnmarshalFirst(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		var v any
		rest, err := UnmarshalFirst(data, &v)
		if err != nil {
			return
		}
		if len(rest) > len(data) {
			t.Fatalf("rest longer than input: len(rest)=%d len(data)=%d", len(rest), len(data))
		}
		consumed := len(data) - len(rest)
		if consumed < 0 || consumed > len(data) {
			t.Fatalf("bad consumed=%d for len(data)=%d", consumed, len(data))
		}
		if !bytes.Equal(rest, data[consumed:]) {
			t.Fatalf("rest is not a suffix of input:\ninput=%x\nrest=%x", data, rest)
		}
		// The consumed prefix must be a single well-formed item.
		if werr := Wellformed(data[:consumed]); werr != nil {
			t.Fatalf("consumed prefix not well-formed: %v\nprefix=%x", werr, data[:consumed])
		}

		// DiagnoseFirst must consume the same prefix.
		_, drest, derr := DiagnoseFirst(data)
		if derr != nil {
			t.Fatalf("DiagnoseFirst failed where UnmarshalFirst succeeded: %v\ninput=%x", derr, data)
		}
		if len(drest) != len(rest) {
			t.Fatalf("DiagnoseFirst consumed %d bytes, UnmarshalFirst consumed %d\ninput=%x",
				len(data)-len(drest), consumed, data)
		}
	})
}

// FuzzDiagnose exercises the diagnostic-notation renderer for the no-panic
// oracle and sequence consistency. Diagnose requires exactly one item;
// DiagnoseFirst accepts a sequence. It does NOT verify EDN correctness.
func FuzzDiagnose(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Diagnose(data)
		if err == nil && Wellformed(data) != nil {
			t.Fatalf("Diagnose succeeded (%q) but Wellformed failed\ninput=%x", s, data)
		}
		// DiagnoseFirst over the whole input must not panic and must make
		// progress (consume >0 bytes) whenever it succeeds on non-empty input.
		_, rest, err2 := DiagnoseFirst(data)
		if err2 == nil && len(data) > 0 && len(rest) >= len(data) {
			t.Fatalf("DiagnoseFirst made no progress: len(rest)=%d len(data)=%d\ninput=%x",
				len(rest), len(data), data)
		}
	})
}

// FuzzDecModeMatrix derives a DecMode from a prefix of the input and decodes
// the remainder with it. This sweeps the option space (limits, tag handling,
// UTF-8, dup-key policy, big-int handling, simple-value and NaN/Inf handling)
// for the no-panic oracle across option combinations.
//
// It does NOT assert decoded values, only that no option combination can be
// driven to panic/hang and that any successful decode re-encodes without panic.
func FuzzDecModeMatrix(f *testing.F) {
	// Seed with option-prefix + payload pairs.
	for _, s := range fuzzSeeds {
		f.Add(byte(0), byte(0), byte(0), byte(0), mustHexDecode(s))
	}
	f.Fuzz(func(t *testing.T, o0, o1, o2, o3 byte, payload []byte) {
		opts := DecOptions{
			DupMapKey:         DupMapKeyMode(o0 % 2),
			IndefLength:       IndefLengthMode(o1 % 2),
			TagsMd:            TagsMode(o1 >> 1 % 2),
			IntDec:            IntDecMode(o2 % 3),
			UTF8:              UTF8Mode(o2 >> 2 % 2),
			BignumTag:         BignumTagMode(o3 % 2),
			ExtraReturnErrors: ExtraDecErrorCond(o3 >> 1 % 2),
			// Keep limits legal but small-ish to exercise limit paths without
			// invalid-option errors swallowing everything.
			MaxNestedLevels:  4 + int(o0>>1%32),
			MaxArrayElements: 16 + int(o1)*16,
			MaxMapPairs:      16 + int(o2)*16,
		}
		dm, err := opts.DecMode()
		if err != nil {
			return // invalid option combination; nothing to decode
		}
		var v any
		if err := dm.Unmarshal(payload, &v); err != nil {
			return
		}
		// Successful decode under custom mode must be re-encodable with default.
		if _, err := Marshal(v); err != nil {
			t.Fatalf("value decoded under custom DecMode not Marshal-able: %v\npayload=%x opts=%+v",
				err, payload, opts)
		}
	})
}

// FuzzEncodeModes decodes an input leniently and then re-encodes the value with
// each of the library's preset encoding modes. Every preset must either return
// an error or produce well-formed, re-decodable output; none may panic.
//
// It does NOT compare encodings across modes (they intentionally differ).
func FuzzEncodeModes(f *testing.F) {
	addFuzzSeeds(f)

	lenient, err := DecOptions{
		UTF8:      UTF8DecodeInvalid,
		DupMapKey: DupMapKeyQuiet,
	}.DecMode()
	if err != nil {
		f.Fatal(err)
	}

	presets := map[string]EncOptions{
		"default":           {},
		"canonical":         CanonicalEncOptions(),
		"ctap2":             CTAP2EncOptions(),
		"coredet":           CoreDetEncOptions(),
		"preferredUnsorted": PreferredUnsortedEncOptions(),
	}
	modes := make(map[string]EncMode, len(presets))
	for name, opts := range presets {
		em, err := opts.EncMode()
		if err != nil {
			f.Fatalf("EncMode(%s): %v", name, err)
		}
		modes[name] = em
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		var v any
		if err := lenient.Unmarshal(data, &v); err != nil {
			return
		}
		for name, em := range modes {
			enc, err := em.Marshal(v)
			if err != nil {
				continue // mode may legitimately reject some values
			}
			if werr := Wellformed(enc); werr != nil {
				t.Fatalf("%s produced non-well-formed output: %v\ninput=%x enc=%x", name, werr, data, enc)
			}
			var back any
			if err := lenient.Unmarshal(enc, &back); err != nil {
				t.Fatalf("%s output not decodable: %v\ninput=%x enc=%x", name, err, data, enc)
			}
		}
	})
}

// FuzzMarshalToBuffer checks that the UserBufferEncMode path (MarshalToBuffer)
// agrees byte-for-byte with Marshal for the same value and mode, and that
// reusing a non-empty buffer appends rather than corrupts. No-panic oracle too.
//
// It does NOT verify byte-equality for the known key-encoding-collision class
// (Finding F2): when a decoded map[any]any has two keys whose CBOR encodings
// collide, the encoder emits both pairs under the same key and their order
// depends on Go's randomized map iteration, so even the "deterministic" encoder
// is non-deterministic across calls. Those inputs are skipped here (detected via
// duplicate keys in the first encoding) so the buffer-vs-Marshal equality is
// only asserted where encoding is actually deterministic.
func FuzzMarshalToBuffer(f *testing.F) {
	addFuzzSeeds(f)
	em, err := CoreDetEncOptions().UserBufferEncMode()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var v any
		if err := Unmarshal(data, &v); err != nil {
			return
		}
		want, err := em.Marshal(v)
		if err != nil {
			return
		}
		// Skip the F2 non-deterministic key-collision class.
		var dupProbe any
		if err := strictDupMode.Unmarshal(want, &dupProbe); err != nil {
			var dup *DupMapKeyError
			if errors.As(err, &dup) {
				return
			}
		}
		var buf bytes.Buffer
		if err := em.MarshalToBuffer(v, &buf); err != nil {
			t.Fatalf("MarshalToBuffer failed where Marshal succeeded: %v\ninput=%x", err, data)
		}
		if !bytes.Equal(buf.Bytes(), want) {
			t.Fatalf("MarshalToBuffer != Marshal:\ninput=%x\nbuf=%x\nwant=%x", data, buf.Bytes(), want)
		}
		// Reuse with existing content: must append exactly want.
		prefix := []byte{0xde, 0xad}
		buf.Reset()
		buf.Write(prefix)
		if err := em.MarshalToBuffer(v, &buf); err != nil {
			t.Fatalf("MarshalToBuffer (reused buffer) failed: %v\ninput=%x", err, data)
		}
		got := buf.Bytes()
		if !bytes.Equal(got[:len(prefix)], prefix) || !bytes.Equal(got[len(prefix):], want) {
			t.Fatalf("MarshalToBuffer corrupted existing buffer content:\ngot=%x want prefix=%x + %x",
				got, prefix, want)
		}
	})
}

// FuzzDecoderStream treats the input as a CBOR sequence and verifies that the
// streaming Decoder and repeated UnmarshalFirst agree on the item boundaries,
// and that Decoder.Skip consumes the same bytes as a full Decode. No-panic.
//
// It does NOT verify decoded values, only structural agreement and byte counts.
func FuzzDecoderStream(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		// Path A: repeated UnmarshalFirst.
		var firstCounts []int
		rest := data
		for len(rest) > 0 {
			var v any
			r, err := UnmarshalFirst(rest, &v)
			if err != nil {
				break
			}
			firstCounts = append(firstCounts, len(rest)-len(r))
			rest = r
		}

		// Path B: streaming Decoder with Skip, counting bytes per item.
		dec := NewDecoder(bytes.NewReader(data))
		var skipCounts []int
		prev := 0
		for {
			if err := dec.Skip(); err != nil {
				break
			}
			n := dec.NumBytesRead()
			skipCounts = append(skipCounts, n-prev)
			prev = n
		}

		// The two paths must agree on the leading run of item sizes.
		n := len(firstCounts)
		if len(skipCounts) < n {
			n = len(skipCounts)
		}
		for i := 0; i < n; i++ {
			if firstCounts[i] != skipCounts[i] {
				t.Fatalf("item %d size mismatch: UnmarshalFirst=%d Skip=%d\ninput=%x",
					i, firstCounts[i], skipCounts[i], data)
			}
		}
	})
}

// fuzzTaggedStruct is a Go type registered with a CBOR tag number so that the
// TagSet / DecModeWithTags / EncModeWithTags code paths (reworked in #907) are
// exercised by FuzzTagSet.
type fuzzTaggedStruct struct {
	N int    `cbor:"1,keyasint"`
	S string `cbor:"2,keyasint"`
}

// FuzzTagSet exercises tag registration and the tags-enabled encode/decode
// paths: decoding into any, into cbor.Tag, into cbor.RawTag, and into a
// registered Go type, then re-encoding with the matching EncMode.
//
// Oracles: (1) no panic across all of these for any input and a registered
// tag set; (2) a value decoded via the tags-enabled DecMode re-encodes (via the
// matching EncMode) to well-formed CBOR.
//
// It does NOT assert decoded values or that tag numbers round-trip to specific
// Go types; it does not vary the registered tag numbers.
func FuzzTagSet(f *testing.F) {
	addFuzzSeeds(f)
	for _, s := range []string{
		"d912674401020304",     // 4711(h'01020304')
		"d91267a2010102626869", // 4711({1:1, 2:"hi"})
		"d912670a",             // 4711(10)
		"c24101",               // tag 2 bignum
		"d81e820102",           // tag 30 rational [1,2]
	} {
		f.Add(mustHexDecode(s))
	}

	tags := NewTagSet()
	if err := tags.Add(
		TagOptions{EncTag: EncTagRequired, DecTag: DecTagRequired},
		reflect.TypeOf(fuzzTaggedStruct{}), 4711,
	); err != nil {
		f.Fatal(err)
	}
	dm, err := DecOptions{}.DecModeWithTags(tags)
	if err != nil {
		f.Fatal(err)
	}
	em, err := EncOptions{}.EncModeWithTags(tags)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		// Decode into several destinations; none may panic.
		var tg Tag
		_ = dm.Unmarshal(data, &tg)
		var rt RawTag
		_ = dm.Unmarshal(data, &rt)
		var s fuzzTaggedStruct
		_ = dm.Unmarshal(data, &s)

		var v any
		if err := dm.Unmarshal(data, &v); err != nil {
			return
		}
		enc, err := em.Marshal(v)
		if err != nil {
			return
		}
		if werr := Wellformed(enc); werr != nil {
			t.Fatalf("tags-enabled re-encoding is not well-formed: %v\ninput=%x enc=%x", werr, data, enc)
		}
	})
}

// TestDecodeAllocBounded is the bounded-work oracle for the decoder: a CBOR head
// that claims a huge container/string length must be rejected without
// allocating memory proportional to the claimed length (only to the bytes
// actually present). The decoder validates well-formedness first, so a claim of
// 2^32 elements over an empty body fails immediately.
//
// Red/green: if the length-prefix guard (wellformed pre-pass) were removed so
// the parser pre-allocated make([]any, claimed), AllocsPerRun would explode and
// this test would fail (or OOM). It therefore has teeth against the classic
// CBOR length-prefix amplification DoS.
//
// It does NOT measure wall-clock time, nor allocation for deeply nested inputs
// beyond MaxNestedLevels (that path is bounded by the depth limit instead).
func TestDecodeAllocBounded(t *testing.T) {
	cases := map[string][]byte{
		"array 2^32-1 elems, empty body":   {0x9a, 0xff, 0xff, 0xff, 0xff},
		"map 2^32-1 pairs, empty body":     {0xba, 0xff, 0xff, 0xff, 0xff},
		"byte string 2^32-1 bytes, 1 byte": {0x5a, 0xff, 0xff, 0xff, 0xff, 0x00},
		"text string 2^32-1 bytes, 1 byte": {0x7a, 0xff, 0xff, 0xff, 0xff, 0x00},
		"array 2^63 elems (uint64 head)":   {0x9b, 0x80, 0, 0, 0, 0, 0, 0, 0},
	}
	for name, data := range cases {
		data := data
		t.Run(name, func(t *testing.T) {
			var v any
			if err := Unmarshal(data, &v); err == nil {
				t.Fatalf("expected error for oversized claim, got nil (input=%x)", data)
			}
			const maxAllocs = 64
			avg := testing.AllocsPerRun(50, func() {
				var v any
				_ = Unmarshal(data, &v)
			})
			if avg > maxAllocs {
				t.Fatalf("decode of oversized-claim input allocated %.0f objects/run (> %d); "+
					"possible length-prefix amplification (input=%x)", avg, maxAllocs, data)
			}
		})
	}
}
