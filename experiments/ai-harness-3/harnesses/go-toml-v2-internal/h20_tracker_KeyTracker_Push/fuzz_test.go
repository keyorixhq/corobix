// Harness for tracker.KeyTracker.Push, written from the prepared input file
// only.
//
// KeyTracker is used from a zero value. The node argument comes from the
// unstable.Parser: reset it with the fuzz bytes, walk the top-level
// expressions, and push key-carrying expressions (Table, ArrayTable, KeyValue).
//
// Oracle: no panic on nodes the parser produced; Key() never shrinks after a
// Push; pushing the same node twice does not shrink either.
//
// Internal package: compiled inside a copy of the module.
package h20

import (
	"testing"

	"github.com/pelletier/go-toml/v2/internal/tracker"
	"github.com/pelletier/go-toml/v2/unstable"
)

func FuzzKeyTrackerPush(f *testing.F) {
	f.Add([]byte("a = 1\n"))
	f.Add([]byte("a.b.c = 1\n[t.u]\nx = 1\n[[arr.v]]\ny = 2\n"))
	f.Add([]byte("\"quoted key\" = 'v'\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var p unstable.Parser
		p.Reset(data)
		var kt tracker.KeyTracker
		for p.NextExpression() {
			e := p.Expression()
			if e == nil {
				continue
			}
			switch e.Kind {
			case unstable.Table, unstable.ArrayTable, unstable.KeyValue:
			default:
				continue
			}
			before := len(kt.Key())
			kt.Push(e)
			after := len(kt.Key())
			if after < before {
				t.Fatalf("Push shrank the key from %d to %d parts", before, after)
			}
			kt.Push(e)
			if again := len(kt.Key()); again < after {
				t.Fatalf("second Push shrank the key from %d to %d parts", after, again)
			}
		}
	})
}

func TestPositiveControl_KeyTrackerPush(t *testing.T) {
	var p unstable.Parser
	p.Reset([]byte("a.b = 1\n"))
	var kt tracker.KeyTracker
	if !p.NextExpression() {
		t.Fatal("no expression")
	}
	kt.Push(p.Expression())
	if len(kt.Key()) == 0 {
		t.Fatal("Push left the key empty")
	}
}
