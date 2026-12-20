package oraclekit

import (
	"fmt"
	"reflect"
)

// Rewrite is one semantics-preserving transformation of a text document.
type Rewrite struct {
	Name   string // stable id, appears in failure messages
	Format string // "json", "yaml", "xml"
	// Rule names the specification rule that makes the rewrite neutral. A
	// rewrite without a rule does not belong in the table.
	Rule string
	// Caveat names a decoder property the rewrite assumes (for example "numbers
	// decoded as floats"); empty for unconditional rewrites. Caveated rewrites
	// are kept out of the default sets.
	Caveat string
	// Apply returns the rewritten bytes and true, or (nil, false) if the
	// rewrite is not applicable or not provably neutral for this input. It
	// must never panic and must not alias or modify its argument.
	Apply func(src []byte) ([]byte, bool)
}

// MetaOpts tunes Metamorphic. The zero value is usable.
type MetaOpts[T any] struct {
	Equal    func(a, b T) bool // default reflect.DeepEqual
	Classify func(error) string
	// OnlyValid skips every rewrite when the original input does not decode.
	// The textual rewrites are only neutral for well-formed documents; for
	// malformed text they can repair or break it, which says nothing about the
	// library. Use it for formats with fragile indentation rules (YAML).
	OnlyValid bool
}

// Metamorphic decodes data and every applicable rewrite of data and requires
// the same decoded value, or the same error class. It returns the names of the
// rewrites that applied (so a harness can count coverage) and the first
// violation.
//
// It does NOT verify that the decoded value is right, and it is only as good as
// the rewrite table: a rewrite that is neutral by the spec but not by the
// library's documented behaviour (typed integer fields vs "1.0", duplicate
// keys, insertion-ordered maps exposed to the caller) gives false positives;
// see Rewrite.Caveat. Rewrites are textual and conservative: they skip inputs
// they cannot prove neutral for, so inputs with exotic syntax get less
// coverage, not false alarms.
func Metamorphic[T any](dec func([]byte) (T, error), data []byte, rws []Rewrite, o MetaOpts[T]) ([]string, error) {
	eq := o.Equal
	if eq == nil {
		eq = func(a, b T) bool { return reflect.DeepEqual(a, b) }
	}
	cl := o.Classify
	if cl == nil {
		cl = defaultClassify
	}
	ref, refErr := dec(data)
	var applied []string
	if o.OnlyValid && refErr != nil {
		return nil, nil
	}
	for _, rw := range rws {
		out, ok := safeApply(rw, data)
		if !ok {
			continue
		}
		applied = append(applied, rw.Name)
		got, err := dec(out)
		switch {
		case refErr == nil && err == nil:
			if !eq(ref, got) {
				return applied, fmt.Errorf("metamorphic: rewrite %q (rule: %s) changed the decoded value (input %d bytes, rewritten %d bytes)", rw.Name, rw.Rule, len(data), len(out))
			}
		case refErr != nil && err != nil:
			if cl(refErr) != cl(err) {
				return applied, fmt.Errorf("metamorphic: rewrite %q (rule: %s) changed the error class %q -> %q", rw.Name, rw.Rule, cl(refErr), cl(err))
			}
		default:
			return applied, fmt.Errorf("metamorphic: rewrite %q (rule: %s) flipped success/failure (original err=%v, rewritten err=%v)", rw.Name, rw.Rule, refErr != nil, err != nil)
		}
	}
	return applied, nil
}

func safeApply(rw Rewrite, src []byte) (out []byte, ok bool) {
	defer func() {
		if recover() != nil {
			out, ok = nil, false
		}
	}()
	cp := append([]byte(nil), src...)
	return rw.Apply(cp)
}
