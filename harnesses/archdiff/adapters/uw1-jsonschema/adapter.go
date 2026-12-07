package adapter

import (
	"bytes"
	"testing"

	sjs "github.com/santhosh-tekuri/jsonschema/v6"
)

func init() {
	AdxRegister("jsonschema-v6", func(tb testing.TB) [][]byte {
		var o [][]byte
		for _, s := range rawSeeds {
			o = append(o, adxFrame([][]byte{[]byte(s[0]), []byte(s[1])}))
		}
		return o
	}, func(in []byte, d *AdxD) {
		fr := AdxFrames(in)
		for len(fr) < 2 {
			fr = append(fr, nil)
		}
		schema, inst := fr[0], fr[1]
		if len(schema) > maxInput || len(inst) > maxInput {
			d.Str("skip", "size")
			return
		}
		doc, err := sjs.UnmarshalJSON(bytes.NewReader(schema))
		d.Err("schema-json", err)
		if err != nil {
			return
		}
		c := sjs.NewCompiler()
		d.Err("add", c.AddResource(schemaURL, doc))
		sch, err := c.Compile(schemaURL)
		d.Err("compile", err)
		if err != nil {
			return
		}
		iv, err := sjs.UnmarshalJSON(bytes.NewReader(inst))
		d.Err("inst-json", err)
		if err != nil {
			return
		}
		d.Deep()
		d.Err("validate", sch.Validate(iv))
		if allowed := googleAllowed(schema); allowed {
			cm, vd, io := googleVerdict(schema, inst, true)
			d.Bool("g.compiled", cm)
			d.Bool("g.valid", vd)
			d.Bool("g.inst", io)
		}
	})
	AdxFramed("jsonschema-v6")
}
