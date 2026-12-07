// Package adxrt is the archdiff runtime: a canonical result digest (AdxD), a
// target registry, a deterministic mutator and a corpus runner.
//
// It is stdlib-only and every top-level identifier starts with Adx/adx because the
// driver (archdiff.py) injects this file, with its package clause rewritten, as
// zz_adx_rt_test.go into the package that holds the code under test
// (go build -overlay), so it must not collide with anything there.
package adxrt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------- digest

type adxField struct {
	label string
	kind  byte // b bytes, s string, i int, B bool, f float, e error, a any, p panic, n note (not digested)
	h     uint64
	n     int
	prev  string
	full  string // only filled when adxKeepFull is set
}

// AdxD collects everything observable about one harness call.
type AdxD struct {
	fields []adxField
	errs   int
	deep   bool
}

// Deep marks that the input got past the first-stage parse (for the depth statistic).
func (d *AdxD) Deep() { d.deep = true }

var adxKeepFull bool

// adxFNV is a fast 64-bit word-at-a-time multiplicative hash (name kept from the
// first version, which was FNV-1a: PREREG amendment A3). Little-endian loads are
// explicit so the value is identical on every architecture.
func adxFNV(b []byte) uint64 {
	h := uint64(0x9E3779B97F4A7C15) ^ uint64(len(b))
	for len(b) >= 8 {
		h = (h ^ binary.LittleEndian.Uint64(b)) * 0xff51afd7ed558ccd
		h ^= h >> 32
		b = b[8:]
	}
	for _, c := range b {
		h = (h ^ uint64(c)) * 0x100000001b3
	}
	h ^= h >> 29
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 32
	return h
}

func adxFNVs(s string) uint64 { return adxFNV(unsafe.Slice(unsafe.StringData(s), len(s))) }

func adxPrev(s string) string {
	if len(s) > 96 {
		return strconv.QuoteToASCII(s[:96]) + "..."
	}
	return strconv.QuoteToASCII(s)
}

func (d *AdxD) add(label string, kind byte, h uint64, n int, full string) {
	f := adxField{label: label, kind: kind, h: h, n: n, prev: adxPrev(full)}
	if adxKeepFull {
		f.full = full
	}
	d.fields = append(d.fields, f)
}

// Bytes records output bytes.
func (d *AdxD) Bytes(label string, b []byte) {
	f := adxField{label: label, kind: 'b', h: adxFNV(b), n: len(b)}
	if len(b) > 96 {
		f.prev = strconv.QuoteToASCII(string(b[:96])) + "..."
	} else {
		f.prev = strconv.QuoteToASCII(string(b))
	}
	if adxKeepFull {
		f.full = string(b)
	}
	d.fields = append(d.fields, f)
}

// Str records a string.
func (d *AdxD) Str(label, s string) { d.add(label, 's', adxFNVs(s), len(s), s) }

// Int records an integer.
func (d *AdxD) Int(label string, v int64) {
	d.add(label, 'i', uint64(v), 8, strconv.FormatInt(v, 10))
}

// Bool records a bool.
func (d *AdxD) Bool(label string, v bool) {
	x := int64(0)
	if v {
		x = 1
	}
	d.add(label, 'B', uint64(x), 1, strconv.FormatBool(v))
}

func adxFloatStr(v float64) string {
	if math.IsNaN(v) {
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// F64 records a float by exact bits (every NaN is one value).
func (d *AdxD) F64(label string, v float64) {
	bits := math.Float64bits(v)
	if math.IsNaN(v) {
		bits = 0x7ff8000000000001
	}
	d.add(label, 'f', bits, 8, adxFloatStr(v))
}

// Note records a diagnostic that is NOT part of the digest (timings, env).
func (d *AdxD) Note(label, s string) { d.add(label, 'n', 0, len(s), s) }

var (
	adxReHex  = regexp.MustCompile(`0x[0-9a-fA-F]{4,}`)
	adxReGor  = regexp.MustCompile(`goroutine \d+`)
	adxReTime = regexp.MustCompile(`\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:?\d\d)?`)
	adxRePath = regexp.MustCompile(`(/var/folders/[^\s:"']+|/private/var/[^\s:"']+|/tmp/[^\s:"']+|/Users/[^\s:"']+|/home/[^\s:"']+|/root/[^\s:"']+)`)
)

// AdxNorm applies the fixed error-text normalisation of PREREG section 2.
func AdxNorm(s string) string {
	s = adxReHex.ReplaceAllString(s, "0xADDR")
	s = adxReGor.ReplaceAllString(s, "goroutine N")
	s = adxReTime.ReplaceAllString(s, "<TIME>")
	s = adxRePath.ReplaceAllString(s, "<PATH>")
	return s
}

func adxErrString(err error) string {
	var chain []string
	for e := err; e != nil; {
		chain = append(chain, fmt.Sprintf("%T", e))
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			break
		}
		e = u.Unwrap()
	}
	return strings.Join(chain, ">") + "|" + AdxNorm(err.Error())
}

// Err records an error: type chain plus normalised text. nil is a value too.
func (d *AdxD) Err(label string, err error) {
	s := "nil"
	if err != nil {
		d.errs++
		s = adxErrString(err)
	}
	d.add(label, 'e', adxFNVs(s), len(s), s)
}

func (d *AdxD) panicked(r any) {
	d.errs++
	s := fmt.Sprintf("%T|%s", r, AdxNorm(fmt.Sprint(r)))
	d.add("adx.panic", 'p', adxFNVs(s), len(s), s)
}

// Any records a value through the canonical reflect walk.
func (d *AdxD) Any(label string, v any) {
	var b bytes.Buffer
	adxWalk(&b, reflect.ValueOf(v), 0, map[uintptr]bool{})
	s := b.String()
	d.add(label, 'a', adxFNVs(s), len(s), s)
}

// Digest is the 32-hex-char result digest over every non-note field.
func (d *AdxD) Digest() string {
	h := sha256.New()
	var tmp [8]byte
	for _, f := range d.fields {
		if f.kind == 'n' {
			continue
		}
		h.Write([]byte(f.label))
		h.Write([]byte{0, f.kind})
		binary.LittleEndian.PutUint64(tmp[:], f.h)
		h.Write(tmp[:])
		binary.LittleEndian.PutUint64(tmp[:], uint64(f.n))
		h.Write(tmp[:])
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

var adxTimeType = reflect.TypeOf(time.Time{})

func adxWalk(b *bytes.Buffer, v reflect.Value, depth int, path map[uintptr]bool) {
	if !v.IsValid() {
		b.WriteString("nil")
		return
	}
	if depth > 64 {
		b.WriteString("deep")
		return
	}
	switch v.Kind() {
	case reflect.Bool:
		b.WriteString(strconv.FormatBool(v.Bool()))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		b.WriteString(strconv.FormatInt(v.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		b.WriteString(strconv.FormatUint(v.Uint(), 10))
	case reflect.Float32, reflect.Float64:
		b.WriteString(adxFloatStr(v.Float()))
	case reflect.Complex64, reflect.Complex128:
		c := v.Complex()
		b.WriteString("(" + adxFloatStr(real(c)) + "," + adxFloatStr(imag(c)) + ")")
	case reflect.String:
		b.WriteString(strconv.Quote(v.String()))
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			b.WriteString("nilslice")
			return
		}
		if v.Type().Elem().Kind() == reflect.Uint8 {
			bs := make([]byte, v.Len())
			for i := range bs {
				bs[i] = byte(v.Index(i).Uint())
			}
			b.WriteString("bytes:" + strconv.Itoa(len(bs)) + ":" + hex.EncodeToString(bs))
			return
		}
		b.WriteByte('[')
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			adxWalk(b, v.Index(i), depth+1, path)
		}
		b.WriteByte(']')
	case reflect.Map:
		if v.IsNil() {
			b.WriteString("nilmap")
			return
		}
		type kv struct{ k, v string }
		var kvs []kv
		it := v.MapRange()
		for it.Next() {
			var kb, vb bytes.Buffer
			adxWalk(&kb, it.Key(), depth+1, path)
			adxWalk(&vb, it.Value(), depth+1, path)
			kvs = append(kvs, kv{kb.String(), vb.String()})
		}
		sort.Slice(kvs, func(i, j int) bool { return kvs[i].k < kvs[j].k })
		b.WriteByte('{')
		for i, e := range kvs {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(e.k + ":" + e.v)
		}
		b.WriteByte('}')
	case reflect.Struct:
		if v.Type() == adxTimeType && v.CanInterface() {
			t := v.Interface().(time.Time)
			b.WriteString("time:" + strconv.FormatInt(t.UnixNano(), 10))
			return
		}
		b.WriteString(v.Type().String() + "{")
		for i := 0; i < v.NumField(); i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(v.Type().Field(i).Name + ":")
			adxWalk(b, v.Field(i), depth+1, path)
		}
		b.WriteByte('}')
	case reflect.Ptr:
		if v.IsNil() {
			b.WriteString("nil")
			return
		}
		p := v.Pointer()
		if path[p] {
			b.WriteString("cycle")
			return
		}
		path[p] = true
		b.WriteByte('&')
		adxWalk(b, v.Elem(), depth+1, path)
		delete(path, p)
	case reflect.Interface:
		if v.IsNil() {
			b.WriteString("nil")
			return
		}
		b.WriteString("<" + v.Elem().Type().String() + ">")
		adxWalk(b, v.Elem(), depth+1, path)
	case reflect.Func:
		b.WriteString("func")
	case reflect.Chan:
		b.WriteString("chan")
	default:
		b.WriteString(v.Kind().String())
	}
}

// ---------------------------------------------------------------- mutator

type adxRng struct{ s uint64 }

func (r *adxRng) next() uint64 {
	r.s += 0x9E3779B97F4A7C15
	z := r.s
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}

func (r *adxRng) n(m int) int {
	if m <= 0 {
		return 0
	}
	return int(r.next() % uint64(m))
}

var adxInteresting = []byte{0, 1, 0x7f, 0x80, 0xff, '"', '\\', '<', '>', '&', '{', '}', '[', ']', 0x0a, 0x0d, ' ', '0', '-', 'e'}

func adxMutate(seed []byte, others [][]byte, r *adxRng) []byte {
	b := append([]byte(nil), seed...)
	ops := 1 + r.n(3)
	for o := 0; o < ops; o++ {
		switch r.n(10) {
		case 0:
			if len(b) > 0 {
				b[r.n(len(b))] ^= 1 << uint(r.n(8))
			}
		case 1:
			if len(b) > 0 {
				b[r.n(len(b))] = byte(r.next())
			}
		case 2:
			p := r.n(len(b) + 1)
			ins := make([]byte, 1+r.n(4))
			for i := range ins {
				ins[i] = byte(r.next())
			}
			b = append(b[:p], append(ins, b[p:]...)...)
		case 3:
			if len(b) > 1 {
				p := r.n(len(b))
				l := 1 + r.n(8)
				if p+l > len(b) {
					l = len(b) - p
				}
				b = append(b[:p], b[p+l:]...)
			}
		case 4:
			if len(b) > 1 {
				p := r.n(len(b))
				l := 1 + r.n(16)
				if p+l > len(b) {
					l = len(b) - p
				}
				seg := append([]byte(nil), b[p:p+l]...)
				b = append(b[:p+l], append(seg, b[p+l:]...)...)
			}
		case 5:
			if len(others) > 0 {
				o2 := others[r.n(len(others))]
				if len(o2) > 0 {
					p := r.n(len(o2))
					l := 1 + r.n(32)
					if p+l > len(o2) {
						l = len(o2) - p
					}
					q := r.n(len(b) + 1)
					b = append(b[:q], append(append([]byte(nil), o2[p:p+l]...), b[q:]...)...)
				}
			}
		case 6:
			if len(b) > 0 {
				b[r.n(len(b))] = adxInteresting[r.n(len(adxInteresting))]
			}
		case 7:
			if len(b) > 0 {
				b[r.n(len(b))] += byte(1 + r.n(3))
			}
		case 8:
			if len(b) > 2 {
				b = b[:1+r.n(len(b)-1)]
			}
		case 9:
			if len(b) > 1 {
				i, j := r.n(len(b)), r.n(len(b))
				b[i], b[j] = b[j], b[i]
			}
		}
	}
	return b
}

// ---------------------------------------------------------------- go fuzz v1

// AdxFrames splits a multi-argument input (uvarint length + bytes per argument).
func AdxFrames(in []byte) [][]byte {
	var out [][]byte
	for len(in) > 0 {
		n, k := binary.Uvarint(in)
		if k <= 0 || uint64(len(in)-k) < n {
			out = append(out, in)
			return out
		}
		out = append(out, in[k:k+int(n)])
		in = in[k+int(n):]
	}
	return out
}

func adxFrame(args [][]byte) []byte {
	var out []byte
	for _, a := range args {
		out = binary.AppendUvarint(out, uint64(len(a)))
		out = append(out, a...)
	}
	return out
}

// adxParseGoFuzz decodes a "go test fuzz v1" corpus file. ok=false if not one.
func adxParseGoFuzz(data []byte) (in []byte, ok bool) {
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) < 2 || strings.TrimSpace(lines[0]) != "go test fuzz v1" {
		return nil, false
	}
	var args [][]byte
	for _, ln := range lines[1:] {
		ln = strings.TrimSpace(ln)
		open := strings.IndexByte(ln, '(')
		if open < 0 || !strings.HasSuffix(ln, ")") {
			continue
		}
		typ, body := ln[:open], ln[open+1:len(ln)-1]
		switch typ {
		case "[]byte", "string":
			s, err := strconv.Unquote(body)
			if err != nil {
				continue
			}
			args = append(args, []byte(s))
		default:
			args = append(args, []byte(body))
		}
	}
	if len(args) == 1 {
		return args[0], true
	}
	return adxFrame(args), true
}
