package adxrt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
)

// Digest overhead (PREREG V4): ns per call of the harness body alone versus the
// body plus recording its result into AdxD and computing the digest, on three
// workloads. "runner" adds what adxCall does around the body (input copy, recover,
// timing, the inmut check).

type benchDoc struct {
	Name  string
	Port  int
	Tags  []string
	Attrs map[string]string
	Ratio float64
}

var benchJSON = []byte(`{"Name":"example-host","Port":8443,"Tags":["a","b","c","dd","eee"],"Attrs":{"k1":"v1","k2":"v2","k3":"v3"},"Ratio":0.375}`)

func workSmall(in []byte) (benchDoc, error) {
	var v benchDoc
	err := json.Unmarshal(in, &v)
	return v, err
}

func workBytes(in []byte) []byte {
	out := make([]byte, base64.StdEncoding.EncodedLen(len(in)))
	base64.StdEncoding.Encode(out, in)
	return out
}

func workNested(in []byte) map[string][]any {
	m := map[string][]any{}
	for i := 0; i < 40; i++ {
		k := fmt.Sprintf("key%02d", i)
		m[k] = []any{i, float64(i) / 7, k, []byte(k), map[string]int{"a": i, "b": i * 2}}
	}
	return m
}

func BenchmarkOverhead(b *testing.B) {
	big := bytes.Repeat([]byte("0123456789abcdef"), 192) // 3 KiB in -> 4 KiB out
	b.Run("small-parse/body", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			v, err := workSmall(benchJSON)
			_, _ = v, err
		}
	})
	b.Run("small-parse/digest", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			v, err := workSmall(benchJSON)
			d := &AdxD{}
			d.Err("e", err)
			d.Any("v", v)
			_ = d.Digest()
		}
	})
	b.Run("small-parse/runner", func(b *testing.B) {
		tg := &adxTarget{fn: func(in []byte, d *AdxD) {
			v, err := workSmall(in)
			d.Err("e", err)
			d.Any("v", v)
		}}
		for i := 0; i < b.N; i++ {
			d, _ := adxCall(tg, benchJSON)
			_ = d.Digest()
		}
	})
	b.Run("bytes-4KiB/body", func(b *testing.B) {
		b.SetBytes(4096)
		for i := 0; i < b.N; i++ {
			_ = workBytes(big)
		}
	})
	b.Run("bytes-4KiB/digest", func(b *testing.B) {
		b.SetBytes(4096)
		for i := 0; i < b.N; i++ {
			o := workBytes(big)
			d := &AdxD{}
			d.Bytes("o", o)
			_ = d.Digest()
		}
	})
	b.Run("nested/body", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_ = workNested(nil)
		}
	})
	b.Run("nested/digest", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			m := workNested(nil)
			d := &AdxD{}
			d.Any("m", m)
			_ = d.Digest()
		}
	})
}

func TestDigestCanonical(t *testing.T) {
	a, b := &AdxD{}, &AdxD{}
	a.Any("m", map[string]int{"x": 1, "y": 2, "z": 3})
	for i := 0; i < 50; i++ { // map iteration order must not matter for a map VALUE
		b = &AdxD{}
		b.Any("m", map[string]int{"z": 3, "y": 2, "x": 1})
		if a.Digest() != b.Digest() {
			t.Fatal("map value digest depends on construction order")
		}
	}
	c := &AdxD{}
	c.Any("m", map[string]int{"x": 1, "y": 2, "z": 4})
	if a.Digest() == c.Digest() {
		t.Fatal("different values, same digest")
	}
	n1, n2 := &AdxD{}, &AdxD{}
	n1.F64("f", 0)
	n2.F64("f", -0.0*1)
	nz := 0.0
	n3 := &AdxD{}
	n3.F64("f", -nz)
	_ = n2
	if n1.Digest() != n2.Digest() {
		t.Fatal("0 and literal -0.0*1 should be equal (+0)")
	}
	if n1.Digest() == n3.Digest() {
		t.Fatal("+0 and -0 must differ")
	}
	e1, e2 := &AdxD{}, &AdxD{}
	e1.Err("e", fmt.Errorf("open /tmp/abc123/x: boom at 0xdeadbeef"))
	e2.Err("e", fmt.Errorf("open /tmp/zzz999/x: boom at 0xcafebabe"))
	if e1.Digest() != e2.Digest() {
		t.Fatal("error normalisation failed")
	}
}

func TestMutatorDeterministic(t *testing.T) {
	seed := []byte("hello world, this is a seed")
	r1, r2 := &adxRng{s: 42}, &adxRng{s: 42}
	for i := 0; i < 100; i++ {
		if !bytes.Equal(adxMutate(seed, [][]byte{seed}, r1), adxMutate(seed, [][]byte{seed}, r2)) {
			t.Fatal("mutator not deterministic")
		}
	}
}
