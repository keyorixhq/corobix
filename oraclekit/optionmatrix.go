package oraclekit

import (
	"fmt"
	"math"
	"math/rand"
	"strings"
	"sync"
)

// Value is one setting of one option: a label for messages and a function that
// applies it to the options struct.
type Value[O any] struct {
	Label string
	Apply func(*O)
}

// Axis is one option with the values worth trying (include zero and extremes).
type Axis[O any] struct {
	Name   string
	Values []Value[O]
}

// IntAxis builds an Axis for an int option from a setter and values.
func IntAxis[O any](name string, set func(*O, int), vals ...int) Axis[O] {
	a := Axis[O]{Name: name}
	for _, v := range vals {
		a.Values = append(a.Values, Value[O]{Label: fmt.Sprint(v), Apply: func(o *O) { set(o, v) }})
	}
	return a
}

// BoolAxis builds an Axis for a bool option (false, true).
func BoolAxis[O any](name string, set func(*O, bool)) Axis[O] {
	a := Axis[O]{Name: name}
	for _, v := range []bool{false, true} {
		a.Values = append(a.Values, Value[O]{Label: fmt.Sprint(v), Apply: func(o *O) { set(o, v) }})
	}
	return a
}

// IntExtremes is a starting set for size, depth and limit options: zero, one,
// negative, small, and the 32- and 64-bit extremes.
var IntExtremes = []int{0, 1, -1, 2, 1 << 10, math.MaxInt32, math.MinInt32, math.MaxInt64, math.MinInt64}

// Enumerate calls fn for combinations of the axes, each on a copy of base.
// If the full product has at most limit combinations (limit <= 0 means 256)
// every one is visited. Otherwise it visits every single-axis variation (all
// other axes at their first value), then random combinations up to limit,
// chosen from seed. fn gets a label such as "MaxDepth=0,Strict=true".
//
// A panic inside fn is recovered and returned as an error naming the
// combination, because an option struct that panics the library is a finding.
// The first error stops the walk.
//
// It does NOT verify that the library behaves correctly for an option, only
// what fn checks; it does not know which combinations are documented as
// invalid. If the library rejects a value (zero MaxDepth, say) fn must decide
// whether a rejection is acceptable, otherwise rejections are false positives.
func Enumerate[O any](base O, axes []Axis[O], limit int, seed int64, fn func(label string, o O) error) error {
	if limit <= 0 {
		limit = 256
	}
	total := 1
	for _, a := range axes {
		if len(a.Values) == 0 {
			return fmt.Errorf("option matrix: axis %q has no values", a.Name)
		}
		if total <= limit {
			total *= len(a.Values)
		}
	}
	visit := func(pick []int) error {
		o := base
		parts := make([]string, len(axes))
		for i, a := range axes {
			v := a.Values[pick[i]]
			if v.Apply != nil {
				v.Apply(&o)
			}
			parts[i] = a.Name + "=" + v.Label
		}
		label := strings.Join(parts, ",")
		return runGuarded(label, func() error { return fn(label, o) })
	}
	pick := make([]int, len(axes))
	if total <= limit {
		for {
			if err := visit(pick); err != nil {
				return err
			}
			i := len(pick) - 1
			for ; i >= 0; i-- {
				pick[i]++
				if pick[i] < len(axes[i].Values) {
					break
				}
				pick[i] = 0
			}
			if i < 0 {
				return nil
			}
		}
	}
	n := 0
	if err := visit(pick); err != nil {
		return err
	}
	n++
	for ai, a := range axes {
		for vi := 1; vi < len(a.Values) && n < limit; vi++ {
			for i := range pick {
				pick[i] = 0
			}
			pick[ai] = vi
			if err := visit(pick); err != nil {
				return err
			}
			n++
		}
	}
	rng := rand.New(rand.NewSource(seed))
	for ; n < limit; n++ {
		for i, a := range axes {
			pick[i] = rng.Intn(len(a.Values))
		}
		if err := visit(pick); err != nil {
			return err
		}
	}
	return nil
}

func runGuarded(label string, f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("option matrix [%s]: panic: %v", label, p)
		}
	}()
	if e := f(); e != nil {
		return fmt.Errorf("option matrix [%s]: %w", label, e)
	}
	return nil
}

// Concurrent checks the documented promise that one decoder or encoder
// instance is safe for concurrent use. use wraps a single shared instance; it
// maps an input to a comparable rendering of the result (or an error class).
// Concurrent first computes the sequential reference for every input, then
// runs `workers` goroutines, each doing `iters` calls over the inputs in a
// different rotation, and requires every result to equal the reference. A
// panic in a worker is recovered and returned.
//
// It does NOT detect data races by itself: run the test with -race (needs cgo;
// see RaceEnabled) and the race detector reports them. Without -race it only
// catches races that corrupt the result. It must be used only when the
// documentation promises concurrent safety; many libraries do not, and a
// failure there is an artefact. A shared instance that is stateful by design
// (a streaming decoder) must not be wired here, wire a factory per goroutine
// to test independent instances instead.
func Concurrent(workers, iters int, inputs [][]byte, use func(in []byte) (string, error)) error {
	if workers < 2 {
		workers = 2
	}
	if iters < 1 {
		iters = 1
	}
	type ref struct {
		s   string
		err string
	}
	refs := make([]ref, len(inputs))
	for i, in := range inputs {
		var s string
		var err error
		if msg := runRecover(func() { s, err = use(in) }); msg != "" {
			return fmt.Errorf("concurrent: sequential reference run panicked on input #%d: %s", i, msg)
		}
		refs[i].s = s
		if err != nil {
			refs[i].err = err.Error()
		}
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		fail error
	)
	setFail := func(e error) {
		mu.Lock()
		if fail == nil {
			fail = e
		}
		mu.Unlock()
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			defer func() {
				if p := recover(); p != nil {
					setFail(fmt.Errorf("concurrent: worker %d panic: %v", w, p))
				}
			}()
			for it := 0; it < iters; it++ {
				for k := range inputs {
					i := (k + w + it) % len(inputs)
					s, err := use(inputs[i])
					es := ""
					if err != nil {
						es = err.Error()
					}
					if s != refs[i].s || es != refs[i].err {
						setFail(fmt.Errorf("concurrent: worker %d input #%d (%d bytes) result differs from the sequential reference", w, i, len(inputs[i])))
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
	return fail
}
