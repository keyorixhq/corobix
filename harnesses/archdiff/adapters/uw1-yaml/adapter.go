package adapter

import (
	"testing"

	goyaml "go.yaml.in/yaml/v3"
	gopkgyaml "gopkg.in/yaml.v3"
)

func init() {
	AdxRegister("yaml-v3", func(tb testing.TB) [][]byte {
		var o [][]byte
		for _, s := range seeds {
			o = append(o, []byte(s))
		}
		return o
	}, func(in []byte, d *AdxD) {
		if len(in) > 4096 {
			d.Str("skip", "size")
			return
		}
		var a, b any
		err := gopkgyaml.Unmarshal(in, &a)
		if err == nil {
			d.Deep()
		}
		d.Err("gopkg", err)
		d.Any("gopkg.v", a)
		d.Err("goyaml", goyaml.Unmarshal(in, &b))
		d.Any("goyaml.v", b)
		var m map[string]any
		d.Err("map", goyaml.Unmarshal(in, &m))
		d.Any("map.v", m)
	})
}
