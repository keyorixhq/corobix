package p5

import (
	"runtime"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func alloc(t *testing.T, depth int) uint64 {
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(`{"type":"array","items":{"$ref":"#"}}`))
	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(strings.Repeat("[", depth) + "1" + strings.Repeat("]", depth)))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("mem://s.json", doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("mem://s.json")
	if err != nil {
		t.Fatal(err)
	}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	e := sch.Validate(inst)
	runtime.ReadMemStats(&m1)
	runtime.KeepAlive(e)
	return m1.TotalAlloc - m0.TotalAlloc
}

// Fails when allocation per Validate grows faster than linear with depth.
func TestValidateAllocationIsNotQuadratic(t *testing.T) {
	a2, a4 := alloc(t, 2000), alloc(t, 4000)
	r := float64(a4) / float64(a2)
	t.Logf("depth 2000: %d KiB, depth 4000: %d KiB, ratio %.2f (linear 2, quadratic 4)", a2>>10, a4>>10, r)
	if a4 > 16<<20 && r > 3 {
		t.Fatalf("quadratic growth: ratio %.2f, %d MiB at depth 4000", r, a4>>20)
	}
}
