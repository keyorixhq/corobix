package yamlwave1

import (
	"strings"
	"testing"

	oasyaml "github.com/oasdiff/yaml"
	oasyaml3 "github.com/oasdiff/yaml3"
	goyaml "go.yaml.in/yaml/v3"
	gopkgyaml "gopkg.in/yaml.v3"

	"fuzzcorpus/fuzzguard"
	"fuzzcorpus/fuzzguard/cost"
)

// CPU-growth oracle for the four YAML decoders. Scaling: the fuzzed document
// nested k times under distinct top-level keys (each copy indented two spaces),
// so a valid node stays valid and the work should grow linearly in k.

const costInputCap = 256

func nestK(data string, k int) []byte {
	var b strings.Builder
	for i := 0; i < k; i++ {
		b.WriteString("k")
		b.WriteString(string(rune('a' + i)))
		b.WriteString(":\n")
		for _, line := range strings.Split(data, "\n") {
			if line == "" {
				b.WriteString("\n")
				continue
			}
			b.WriteString("  ")
			b.WriteString(line)
			b.WriteString("\n")
		}
	}
	return []byte(b.String())
}

var decoders = []struct {
	name string
	fn   func([]byte)
}{
	{"gopkg.in/yaml.v3", func(b []byte) { var v any; _ = gopkgyaml.Unmarshal(b, &v) }},
	{"go.yaml.in/yaml/v3", func(b []byte) { var v any; _ = goyaml.Unmarshal(b, &v) }},
	{"oasdiff/yaml3", func(b []byte) { var v any; _ = oasyaml3.Unmarshal(b, &v) }},
	{"oasdiff/yaml", func(b []byte) {
		var v any
		_, _ = oasyaml.Unmarshal(b, &v, oasyaml.DecodeOpts{DisableTimestamps: true})
	}},
}

func FuzzYAMLCost(f *testing.F) {
	for _, s := range seeds {
		if len(s) <= costInputCap {
			f.Add(s)
		}
	}
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) == 0 || len(data) > costInputCap {
			return
		}
		docs := map[int][]byte{1: nestK(data, 1), 2: nestK(data, 2), 4: nestK(data, 4)}
		for _, d := range decoders {
			d := d
			fuzzguard.FuzzGuard(t.Fatalf, d.name+" cost sweep", func() {
				cost.AssertNotSuperlinear(t.Errorf, d.name, cost.Opts{}, func(k int) { d.fn(docs[k]) })
			})
		}
	})
}
