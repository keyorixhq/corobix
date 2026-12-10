// Package oracle is the one place that says which checks crbx-fz applies to a
// target. It reports the choice; it does not make the checks: those live in the
// generated harness (package harness) and in the runner and triage (packages
// run and triage). oracle_test.go compares this table with the generated code,
// so a row without a check, or a check without a row, fails the build.
//
// Only checks that exist in the engine belong here. A new oracle, including an
// opt-in one, gets its row in the change that adds the check.
package oracle

import "github.com/keyorixhq/corobix/engine/target"

// Oracle is one check the engine can apply to a target.
type Oracle struct {
	ID          string
	Description string
	// Option is the command-line option that switches the check on; "" means it
	// is on by default.
	Option string
	// Applies says whether the check fits the target (with Option, when it has one).
	Applies func(target.Target) bool
}

// Available is a check that would apply to a target if an option were given.
type Available struct {
	ID     string `json:"id"`
	Option string `json:"option"`
}

func always(target.Target) bool { return true }

func roundTrip(t target.Target) bool {
	return t.Pair != nil && (t.Pair.Shape == "any" || t.Pair.Shape == "typed")
}

func sibling(t target.Target) bool { return t.Pair != nil && t.Pair.Shape == "sibling" }

func cgo(t target.Target) bool { return t.Cgo }

// Table lists every check, in the order they are reported.
var Table = []Oracle{
	{ID: "panic", Description: "the call panics (index, nil, any other panic)", Applies: always},
	{ID: "stack-overflow", Description: "recursion passes the 64 MiB stack limit", Applies: always},
	{ID: "timeout", Description: "one call runs longer than the time limit", Applies: always},
	{ID: "out-of-memory", Description: "the heap passes the memory limit during a call", Applies: always},
	{ID: "allocation-limit", Description: "one call allocates more than 257 MiB plus 1000 bytes per input byte", Applies: always},
	{ID: "allocation-amplification", Description: "a small input makes the call allocate megabytes, far above what an empty input does", Applies: always},
	{ID: "superlinear-cost", Description: "allocation or CPU time grows faster than linearly when the input is repeated (sampled inputs)", Applies: always},
	{ID: "nesting-cost", Description: "allocation grows faster than linearly when the input is nested deeper (sampled inputs)", Applies: always},
	{ID: "round-trip", Description: "decode(encode(decode(x))) fails or differs from decode(x)", Applies: roundTrip},
	{ID: "sibling", Description: "two forms of one entry point disagree on the same input", Applies: sibling},
	{ID: "c-fault", Description: "a fatal signal inside C code, with no Go panic", Applies: cgo},
	{ID: "c-sanitizer", Description: "a sanitizer reports a memory error in C code (quick only; Linux amd64, arm64, loong64)", Option: "--asan", Applies: cgo},
	{ID: "version-differential", Description: "the pinned and a newer version of the module behave differently on kept inputs (a lead for a person, not a finding; offline unless --latest)", Option: "vdiff", Applies: always},
}

// For returns the checks applied to t by default and those an option would add.
// Both are non-nil, so they encode as JSON arrays.
func For(t target.Target) (applied []string, available []Available) {
	applied, available = []string{}, []Available{}
	for _, o := range Table {
		switch {
		case !o.Applies(t):
		case o.Option == "":
			applied = append(applied, o.ID)
		default:
			available = append(available, Available{ID: o.ID, Option: o.Option})
		}
	}
	return applied, available
}
