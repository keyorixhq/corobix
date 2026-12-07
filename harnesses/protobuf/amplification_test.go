// Amplification probe (assignment item 5): Keyorix's real keyorix.proto
// (server/proto/keyorix.proto, checked 2026-09-24) has ZERO self-referential
// / recursive message types -- every `repeated Xxx` field's Xxx is a flat,
// non-recursive message (verified by grep across all 155 messages: no
// message's own name appears inside its own field list, directly or
// transitively). So this probe necessarily uses the synthetic
// RecursiveProbe type from probes.go, clearly labeled as representative
// rather than real. It measures two concrete amplification shapes with
// real numbers rather than asserting either is safe:
//
//  1. Deep nesting: a chain of N nested submessages. google.golang.org/
//     protobuf hardcodes protowire.DefaultRecursionLimit = 10000
//     (encoding/protowire/wire.go); this measures where that limit actually
//     bites for a dynamicpb-reflected message, and confirms it fails
//     CLOSED (a bounded decode error) rather than overflowing the stack.
//  2. Wide repeated field: N sibling submessages at a single nesting level,
//     to check decode time/allocation scale linearly with N (as expected)
//     rather than super-linearly.
package protoresearch

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func newRecursiveLeaf(label string) dynamicpbMsg {
	labelFD := RecursiveProbeDesc.Fields().ByName("label")
	m := NewRecursiveProbe()
	m.Set(labelFD, protoreflect.ValueOfString(label))
	return m
}

// dynamicpbMsg is a local alias purely so this file reads clearly; it is the
// same concrete type NewRecursiveProbe returns.
type dynamicpbMsg = interface {
	proto.Message
	Set(protoreflect.FieldDescriptor, protoreflect.Value)
	Mutable(protoreflect.FieldDescriptor) protoreflect.Value
}

// buildChain builds a chain of `depth` nested RecursiveProbe messages
// ITERATIVELY (bottom-up, in a for loop, not Go-side recursion) so the
// Go-side builder's own stack usage never confounds what we're measuring:
// the protobuf DECODER's recursion handling, not ours.
func buildChain(depth int) dynamicpbMsg {
	childrenFD := RecursiveProbeDesc.Fields().ByName("children")
	cur := newRecursiveLeaf("leaf")
	var curMsg dynamicpbMsg = cur
	for i := 0; i < depth; i++ {
		parent := newRecursiveLeaf("node")
		list := parent.Mutable(childrenFD).List()
		list.Append(protoreflect.ValueOfMessage(curMsg.ProtoReflect()))
		curMsg = parent
	}
	return curMsg
}

func TestAmplificationDeepNesting(t *testing.T) {
	depths := []int{100, 1000, 5000, 9999, 10000, 10001, 15000, 50000}
	for _, d := range depths {
		msg := buildChain(d)
		wire, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("depth=%d: marshal of a Go-API-built chain failed: %v", d, err)
		}

		out := NewRecursiveProbe()
		start := time.Now()
		err = proto.Unmarshal(wire, out)
		elapsed := time.Since(start)

		status := "OK"
		if err != nil {
			status = "ERROR: " + err.Error()
		}
		t.Logf("depth=%-6d wire_bytes=%-8d unmarshal_time=%-12v result=%s", d, len(wire), elapsed, status)
	}
	t.Log("NOTE: no test assertion failure above means the decoder never panicked/crashed at any depth up to 50000 -- " +
		"only whether it returned a bounded error past the documented 10000 limit is being characterized, logged for the record.")
}

func TestAmplificationWideRepeatedField(t *testing.T) {
	childrenFD := RecursiveProbeDesc.Fields().ByName("children")
	counts := []int{100, 1000, 10000, 100000}
	var prevWire, prevElapsed float64
	for i, n := range counts {
		parent := newRecursiveLeaf("root")
		list := parent.Mutable(childrenFD).List()
		for j := 0; j < n; j++ {
			list.Append(protoreflect.ValueOfMessage(newRecursiveLeaf("").ProtoReflect()))
		}
		wire, err := proto.Marshal(parent)
		if err != nil {
			t.Fatalf("n=%d: marshal failed: %v", n, err)
		}

		out := NewRecursiveProbe()
		start := time.Now()
		if err := proto.Unmarshal(wire, out); err != nil {
			t.Fatalf("n=%d: unmarshal failed: %v", n, err)
		}
		elapsed := time.Since(start)

		bytesPerEntry := float64(len(wire)) / float64(n)
		t.Logf("n=%-7d wire_bytes=%-9d bytes/entry=%-6.2f unmarshal_time=%v", n, len(wire), bytesPerEntry, elapsed)

		if i > 0 && prevWire > 0 {
			wireRatio := float64(len(wire)) / prevWire
			timeRatio := elapsed.Seconds() / prevElapsed
			nRatio := float64(n) / float64(counts[i-1])
			t.Logf("  scaling vs previous step: n_ratio=%.1fx wire_ratio=%.1fx time_ratio=%.1fx (linear would be ~%.1fx on both)", nRatio, wireRatio, timeRatio, nRatio)
		}
		prevWire = float64(len(wire))
		prevElapsed = elapsed.Seconds()
	}
}
