// Package planted holds defects that archdiff MUST detect (P1..P5) and controls
// that it must stay silent on (see PREREG.md section 8). Every function has one
// clear cause; the adapters are in ../adapters/planted.
package planted

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"unsafe"
)

// P1: a*b+c. arm64 (and amd64 GOAMD64=v3) fuse it into one FMA; amd64 v1 rounds
// the product first.
//
//go:noinline
func FMA(a, b, c float64) float64 { return a*b + c }

// P2: result depends on map iteration order (string join and float accumulation).
func MapOrder(in []byte) (string, float64) {
	m := map[string]float64{}
	for i, b := range in {
		m["k"+strconv.Itoa(int(b))] += float64(int64(b)<<uint(40+i%12)) * [2]float64{1, -0.3}[i%2]
	}
	var sb strings.Builder
	var sum float64
	for k, v := range m {
		sb.WriteString(k)
		sb.WriteByte(',')
		sum += v
	}
	return sb.String(), sum
}

var racy int

// P3: unsynchronised counter; lost updates when goroutines run in parallel.
func Racy(in []byte) int {
	racy = 0
	var wg sync.WaitGroup
	n := 100000 + len(in)*100
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < n; i++ {
				racy++
			}
		}()
	}
	wg.Wait()
	return racy
}

// P4: reads the unwritten tail of a strings.Builder allocation (Grow uses a
// non-zeroing allocation), so the bytes depend on heap history.
func Uninit(in []byte) []byte {
	// natural-looking scratch work that leaves same-size-class garbage behind
	scratch := strings.Repeat(string(in), 3)
	if len(scratch) > 40 {
		scratch = scratch[:40]
	}
	_ = strings.ToUpper(scratch)
	var sb strings.Builder
	sb.Grow(64)
	sb.WriteString("hdr:")
	s := sb.String()
	tail := unsafe.Slice(unsafe.StringData(s), 64)[len(s):]
	return append([]byte(nil), tail...)
}

// Controls ------------------------------------------------------------------

func CtlInt(in []byte) (uint32, int64, uint8) {
	var h uint32 = 2166136261
	var s int64
	var x uint8
	for _, b := range in {
		h = (h ^ uint32(b)) * 16777619
		s += int64(int8(b)) * 31
		x += b << 3
	}
	return h, s, x
}

func CtlSortedMap(in []byte) string {
	m := map[int]int{}
	for _, b := range in {
		m[int(b)]++
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var sb strings.Builder
	for _, k := range keys {
		sb.WriteString(strconv.Itoa(k) + "=" + strconv.Itoa(m[k]) + ",")
	}
	return sb.String()
}

func CtlMutex(in []byte) int {
	var mu sync.Mutex
	c := 0
	var wg sync.WaitGroup
	n := 20000 + len(in)*100
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < n; i++ {
				mu.Lock()
				c++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return c
}

var ctlPool = sync.Pool{New: func() any { return make([]byte, 64) }}

// CtlZeroed reuses pooled buffers but clears them: no stale data.
func CtlZeroed(in []byte) []byte {
	b := ctlPool.Get().([]byte)
	clear(b)
	copy(b, in)
	out := append([]byte(nil), b...)
	ctlPool.Put(b)
	return out
}
