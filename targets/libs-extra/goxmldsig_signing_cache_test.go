package libsextra

import (
	"math/rand"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// TestDsigSigningCacheEquivalence: the documents built with the signing caches are byte
// for byte the documents built without them, over many pseudo-random inputs, and a second
// (cache-hit) build equals the first.
func TestDsigSigningCacheEquivalence(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	build := func(specs []dsigRefSpec, idx int, wire string, disable bool) string {
		dsigDisableCache = disable
		defer func() { dsigDisableCache = false }()
		el, ok := dsigBuildMultiRefDoc(t, dsig.NewDefaultSigningContext(dsigMemKeyStore{}), specs, idx, wire)
		if !ok {
			return "!construction-failed"
		}
		doc := etree.NewDocument()
		doc.SetRoot(el.Copy())
		out, err := doc.WriteToString()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for i := 0; i < 400; i++ {
		n := 2 + rng.Intn(3)
		specs := make([]dsigRefSpec, n)
		for j := range specs {
			specs[j] = dsigRefSpec{id: dsigIDPool[rng.Intn(len(dsigIDPool))], content: dsigContentPool[rng.Intn(len(dsigContentPool))]}
		}
		idx := rng.Intn(n)
		wire := specs[idx].content
		want := build(specs, idx, wire, true)
		first := build(specs, idx, wire, false)
		hit := build(specs, idx, wire, false)
		if first != want || hit != want {
			t.Fatalf("input %d (%+v idx=%d): cached document differs from the uncached one\nwant %s\nfirst %s\nhit   %s", i, specs, idx, want, first, hit)
		}
	}
}
