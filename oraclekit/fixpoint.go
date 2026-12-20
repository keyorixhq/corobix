package oraclekit

import (
	"bytes"
	"fmt"
	"reflect"
)

// Class is the classification of a fixpoint outcome.
type Class int

const (
	// ClassOK: decode(encode(decode(b))) == decode(b) and encode is idempotent.
	ClassOK Class = iota
	// ClassRejected: the input does not decode; nothing to check.
	ClassRejected
	// ClassLossy: the round trip changed the value but the caller's Lossy
	// predicate documents the change as an accepted conversion.
	ClassLossy
	// ClassDefect: round trip failed and no documented conversion explains it.
	ClassDefect
)

func (c Class) String() string {
	switch c {
	case ClassOK:
		return "ok"
	case ClassRejected:
		return "rejected"
	case ClassLossy:
		return "lossy"
	case ClassDefect:
		return "defect"
	}
	return "unknown"
}

// Codec is the one place a library is wired in for Fixpoint.
type Codec[T any] struct {
	Decode func([]byte) (T, error)
	Encode func(T) ([]byte, error)
	// Equal compares two decoded values. Default: reflect.DeepEqual. Supply
	// your own when the type contains NaN, pointers with identity, or cached
	// state (NaN != NaN under DeepEqual and would be a false defect).
	Equal func(a, b T) bool
	// Lossy returns true when (a, b) differ by a documented lossy conversion
	// (for example float32 narrowing, time zone normalisation). Optional.
	Lossy func(a, b T) bool
}

// Outcome is the result of Fixpoint.
type Outcome struct {
	Class  Class
	Detail string // what failed; never contains input bytes
}

// Fixpoint checks v1 = decode(b); e1 = encode(v1); v2 = decode(e1);
// e2 = encode(v2) and requires v2 equals v1 and e2 equals e1 byte for byte.
//
// Classification: input that does not decode is ClassRejected. A value
// mismatch that Codec.Lossy accepts is ClassLossy (report it, do not fail). A
// failure to encode or re-decode a value the decoder itself produced, a value
// mismatch not explained by Lossy, or a non-idempotent encoding is ClassDefect.
// Fuzz targets should fail only on ClassDefect; log ClassLossy counts to find
// conversions nobody documented.
//
// It does NOT verify that e1 is semantically equal to b (the first decode is
// trusted as ground truth), so a decoder and encoder that are wrong in a
// matching way pass. It also cannot see state hidden from Equal. Encoders that
// are not idempotent by design (timestamps, random IVs) will report defects;
// wrap them or normalise before wiring.
func Fixpoint[T any](c Codec[T], b []byte) Outcome {
	eq := c.Equal
	if eq == nil {
		eq = func(a, b T) bool { return reflect.DeepEqual(a, b) }
	}
	v1, err := c.Decode(b)
	if err != nil {
		return Outcome{ClassRejected, "decode rejected input"}
	}
	e1, err := c.Encode(v1)
	if err != nil {
		return Outcome{ClassDefect, fmt.Sprintf("encode of decoded value failed: %v", err)}
	}
	v2, err := c.Decode(e1)
	if err != nil {
		return Outcome{ClassDefect, fmt.Sprintf("decode of own encoding failed (%d bytes): %v", len(e1), err)}
	}
	lossy := false
	if !eq(v1, v2) {
		if c.Lossy != nil && c.Lossy(v1, v2) {
			lossy = true
		} else {
			return Outcome{ClassDefect, fmt.Sprintf("value changed across round trip (encoding %d bytes)", len(e1))}
		}
	}
	e2, err := c.Encode(v2)
	if err != nil {
		return Outcome{ClassDefect, fmt.Sprintf("second encode failed: %v", err)}
	}
	if !bytes.Equal(e1, e2) {
		off := FirstDiff(e1, e2)
		if lossy {
			// A documented lossy step may legitimately need a second pass to
			// settle; report as lossy, not defect.
			return Outcome{ClassLossy, fmt.Sprintf("lossy and encoding not yet idempotent at offset %d", off)}
		}
		return Outcome{ClassDefect, fmt.Sprintf("encode not idempotent: differs at offset %d (len %d vs %d)", off, len(e1), len(e2))}
	}
	if lossy {
		return Outcome{ClassLossy, "value changed by a documented lossy conversion"}
	}
	return Outcome{ClassOK, ""}
}

// Err returns a non-nil error only for ClassDefect, for use in fuzz targets.
func (o Outcome) Err() error {
	if o.Class == ClassDefect {
		return fmt.Errorf("fixpoint defect: %s", o.Detail)
	}
	return nil
}
