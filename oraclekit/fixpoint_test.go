package oraclekit

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

type pair struct{ A, B int }

func parsePair(b []byte) (pair, error) {
	f := strings.Split(string(b), ",")
	if len(f) != 2 {
		return pair{}, fmt.Errorf("want 2 fields")
	}
	a, e1 := strconv.Atoi(f[0])
	c, e2 := strconv.Atoi(f[1])
	if e1 != nil || e2 != nil {
		return pair{}, fmt.Errorf("bad int")
	}
	return pair{a, c}, nil
}

func TestFixpointRedGreen(t *testing.T) {
	good := Codec[pair]{Decode: parsePair, Encode: func(p pair) ([]byte, error) { return []byte(fmt.Sprintf("%d,%d", p.A, p.B)), nil }}
	// Plant: the encoder drops the last field.
	drop := Codec[pair]{Decode: parsePair, Encode: func(p pair) ([]byte, error) { return []byte(fmt.Sprintf("%d,0", p.A)), nil }}

	if o := Fixpoint(good, []byte("1,2")); o.Class != ClassOK {
		t.Fatalf("green: %v %s", o.Class, o.Detail)
	}
	if o := Fixpoint(good, []byte("junk")); o.Class != ClassRejected || o.Err() != nil {
		t.Fatalf("rejected input: %v", o.Class)
	}
	o := Fixpoint(drop, []byte("1,2"))
	if o.Class != ClassDefect || o.Err() == nil {
		t.Fatalf("red (drops last field) must be a defect, got %v", o.Class)
	}
	if strings.Contains(o.Detail, "1,2") {
		t.Fatalf("detail leaks input: %s", o.Detail)
	}
	if o := Fixpoint(drop, []byte("1,0")); o.Class != ClassOK {
		t.Fatalf("input where the dropped field is already zero is not detectable: %v", o.Class)
	}
}

func TestFixpointLossyAndNonIdempotent(t *testing.T) {
	// B is narrowed to a multiple of 10 on encode: a documented lossy conversion.
	lossy := Codec[pair]{
		Decode: parsePair,
		Encode: func(p pair) ([]byte, error) { return []byte(fmt.Sprintf("%d,%d", p.A, p.B/10*10)), nil },
		Lossy:  func(a, b pair) bool { return a.A == b.A && a.B/10*10 == b.B },
	}
	if o := Fixpoint(lossy, []byte("1,25")); o.Class != ClassLossy || o.Err() != nil {
		t.Fatalf("want lossy, got %v %s", o.Class, o.Detail)
	}
	lossy.Lossy = nil
	if o := Fixpoint(lossy, []byte("1,25")); o.Class != ClassDefect {
		t.Fatalf("undocumented loss must be a defect, got %v", o.Class)
	}
	// Equal that treats pairs as equal but whose encoding keeps growing.
	n := 0
	grow := Codec[pair]{
		Decode: parsePair,
		Encode: func(p pair) ([]byte, error) {
			n++
			return []byte(fmt.Sprintf("%d,%d", p.A, p.B) + strings.Repeat(" ", n)), nil
		},
		Equal: func(a, b pair) bool { return true },
	}
	grow.Decode = func(b []byte) (pair, error) { return parsePair([]byte(strings.TrimSpace(string(b)))) }
	if o := Fixpoint(grow, []byte("1,2")); o.Class != ClassDefect || !strings.Contains(o.Detail, "idempotent") {
		t.Fatalf("non-idempotent encoder: %v %s", o.Class, o.Detail)
	}
}
