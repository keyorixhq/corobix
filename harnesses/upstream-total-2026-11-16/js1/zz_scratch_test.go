package jsonschema_test

import (
	"strings"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// scratch: run under -race to check concurrent Validate on a shared
// compiled schema. NOT committed.
func TestScratchConcurrentValidate(t *testing.T) {
	schDoc, _ := jsonschema.UnmarshalJSON(strings.NewReader(
		`{"type":"object","properties":{"a":{"type":"integer"},"b":{"type":"array","items":{"type":"string"},"uniqueItems":true}},"required":["a"],"patternProperties":{"^x":{"type":"number"}},"if":{"required":["a"]},"then":{"minProperties":1}}`))
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	_ = c.AddResource("mem://s", schDoc)
	sch, err := c.Compile("mem://s")
	if err != nil {
		t.Fatal(err)
	}
	insts := []any{}
	for _, s := range []string{
		`{"a":1,"b":["x","y"],"x1":2.5}`,
		`{"a":"no","b":["x","x"]}`,
		`{"b":[1,2]}`,
		`{}`,
		`[1,2,3]`,
	} {
		v, _ := jsonschema.UnmarshalJSON(strings.NewReader(s))
		insts = append(insts, v)
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				inst := insts[(g+i)%len(insts)]
				err := sch.Validate(inst)
				if err != nil {
					_ = err.(*jsonschema.ValidationError).DetailedOutput()
				}
			}
		}(g)
	}
	wg.Wait()
}
