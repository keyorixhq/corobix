// Package target holds the plain data crbx-fz stages pass to each other: the
// functions discovery picked, their parameters and detected encode/decode pairs.
// It has no persistence on purpose: crbx-fz does not keep a store of its own,
// results live in the corobix registry, and stage output is JSON on stdout.
package target

import (
	"strings"

	"github.com/keyorixhq/corobix/engine/gate"
)

// Param describes one parameter of a fuzzed function in a form the harness
// generator can render without needing go/types again.
type Param struct {
	Name    string  `json:"name"`
	Kind    string  `json:"kind"`             // bytes string strings reader int uint bool float ctx anyptr anystr struct ptrstruct oid cert certs certpool stdint flags nil ctor impl
	Type    string  `json:"type,omitempty"`   // Go type text, target package qualified as "target."
	Fields  []Param `json:"fields,omitempty"` // for struct kinds: exported fields we can fill
	Payload bool    `json:"payload,omitempty"`
	// Variadic marks the last parameter of a variadic function: the harness
	// passes the slice with "...". Kind "strings" with a slice Type.
	Variadic bool `json:"variadic,omitempty"`

	// Foreign types: Pkg is the import path of a type declared outside the
	// target package ("" means the target package), PkgName its package name.
	// Type then holds the bare type name.
	Pkg     string `json:"pkg,omitempty"`
	PkgName string `json:"pkg_name,omitempty"`
	// Kind "ctor": a pointer (or value) of a foreign struct built by an exported
	// constructor whose arguments are plain numbers, flags or bools.
	Ctor     string  `json:"ctor,omitempty"`
	CtorPtr  bool    `json:"ctor_ptr,omitempty"` // the constructor returns a pointer
	CtorErr  bool    `json:"ctor_err,omitempty"`
	CtorArgs []Param `json:"ctor_args,omitempty"`
	TypePtr  bool    `json:"type_ptr,omitempty"` // the parameter itself is a pointer
	// Kind "factory": an interface built by an exported function of its own
	// package that returns it (Ctor, CtorArgs; Pkg/Type name the interface).
	// Kind "presets": a slice of Type filled with these exported variables or
	// constants of the type's package (Presets), for such a function's argument.
	Presets []string `json:"presets,omitempty"`
	// Kind "func": a callback; Type is the signature with foreign packages
	// written as «path|name».Type, and the harness passes a function that
	// does nothing and returns zero values.
	// Kind "impl": an interface satisfied by one of these concrete types.
	Impls []Impl `json:"impls,omitempty"`
}

// Impl is a concrete type the harness can use for an interface parameter. Its
// zero value is used: types with unexported pointer, map or function fields
// are never offered.
type Impl struct {
	Pkg     string `json:"pkg,omitempty"` // "" = target package
	PkgName string `json:"pkg_name,omitempty"`
	Name    string `json:"name"`
	Ptr     bool   `json:"ptr,omitempty"` // the pointer type satisfies the interface
}

// Chain is a builder path for a function whose own parameters are all plain
// numbers or flags (unicode.UTF16(endian, bom)): the input reaches code
// through the method calls on what it returns, F(args).Step().Final(input).
type Chain struct {
	Steps        []string `json:"steps,omitempty"` // zero-argument methods, in order
	Final        string   `json:"final"`           // the method that takes the input
	FinalKind    string   `json:"final_kind"`      // bytes or string
	FinalResults int      `json:"final_results,omitempty"`
}

// Pair is a detected encode/decode pair used for the round-trip oracle.
type Pair struct {
	Enc   string `json:"enc"`
	Dec   string `json:"dec"`
	Shape string `json:"shape"` // "any": Unmarshal(data, &v) / Marshal(v);  "typed": Decode(S) (T, error) / Encode(T) S
	EncS  string `json:"enc_s,omitempty"`
	DecS  string `json:"dec_s,omitempty"`
	// Typed shape details.
	DataKind string `json:"data_kind,omitempty"` // "bytes" or "string"
	EncErr   bool   `json:"enc_err,omitempty"`
	// Shape "sibling": two functions of one package that take the same data in different
	// forms (Parse([]byte) and ParseString(string)) and must give the same answer. Enc is the
	// first, Dec the second; DataKind and DataKindB are what each takes. Results counts the
	// results that are not an error; ErrLast says the last result of both is an error.
	DataKindB string `json:"data_kind_b,omitempty"`
	Results   int    `json:"results,omitempty"`
	ErrLast   bool   `json:"err_last,omitempty"`
}

// Target is one function (or round-trip pair) crbx-fz decided to fuzz.
type Target struct {
	ID      string `json:"id"` // stable, human: pkg.Func or pkg.Type.Method
	PkgPath string `json:"pkg_path"`
	// Internal: the package is under an internal/ directory, so code outside the module cannot
	// import it. A finding here may not be reachable from the public API; it needs that check.
	// It is only a mark: such targets are still fuzzed.
	Internal bool   `json:"internal,omitempty"`
	PkgName  string `json:"pkg_name"`
	PkgDir   string `json:"pkg_dir"` // absolute
	File     string `json:"file"`    // absolute path of the declaration
	Line     int    `json:"line"`
	Name     string `json:"name"`
	Recv     string `json:"recv,omitempty"`
	RecvPtr  bool   `json:"recv_ptr,omitempty"`
	Ctor     string `json:"ctor,omitempty"`
	CtorPtr  bool   `json:"ctor_ptr,omitempty"`
	CtorErr  bool   `json:"ctor_err,omitempty"`
	// CtorArgs are the arguments of a constructor that takes plain numbers or
	// flags (parser.NewWithExtensions(ext)): the harness fills them from the input.
	CtorArgs []Param `json:"ctor_args,omitempty"`
	// RecvFields are the exported number and bool fields of a zero-value
	// receiver struct (an options type); the harness fills them from the input.
	RecvFields []Param `json:"recv_fields,omitempty"`
	// Producer is the exported function that builds the receiver from input
	// (Parse, Decode, ...). A chained target runs Producer on part of the fuzz
	// input and then calls the method on what it returned.
	// Chain: see the type; set only on functions with scalar-only parameters.
	Chain *Chain `json:"chain,omitempty"`

	Producer     string   `json:"producer,omitempty"`
	ProducerKind string   `json:"producer_kind,omitempty"` // bytes, string or reader: what Producer takes
	ProducerPtr  bool     `json:"producer_ptr,omitempty"`
	ProducerErr  bool     `json:"producer_err,omitempty"`
	Params       []Param  `json:"params,omitempty"`
	Returns      int      `json:"returns"`
	Class        string   `json:"class"` // bytes text stream struct mixed roundtrip
	Score        int      `json:"score"`
	Reasons      []string `json:"reasons"`
	Cgo          bool     `json:"cgo,omitempty"`
	Pair         *Pair    `json:"pair,omitempty"`
	FuzzFunc     string   `json:"fuzz_func,omitempty"`
	HarnessDir   string   `json:"harness_dir,omitempty"` // relative to module root
	Status       string   `json:"status"`                // harness status (set by later stages)
	StatusNote   string   `json:"status_note,omitempty"`
	// SeedCause, on a seed-crash: timeout, harness or target (see harness.SeedCause).
	SeedCause string `json:"seed_cause,omitempty"`
	// SeedCost, when a starting input shows more than linear cost: what the cost check said.
	// The target is still fuzzed; starting inputs are not judged by the check while fuzzing.
	SeedCost string `json:"seed_cost,omitempty"`
	// SeedHit: a starting input already failed inside the target (see harness.SeedCause); it was left
	// out and the target is fuzzed. A candidate finding on documented input, not found by fuzzing.
	SeedHit string `json:"seed_hit,omitempty"`
	// Gate is the quality verdict of the generated harness (package gate), set by
	// harness.ApplyGate; nil when the gate did not run (--no-gate, no harness).
	Gate *gate.GateResult `json:"gate,omitempty"`
	// Timeout is set only on a target read from a keyorix targets.conf (package
	// fuzzconf): its go test -fuzztime, as written.
	Timeout string `json:"timeout,omitempty"`
	Skipped string `json:"skipped,omitempty"` // why discovery did not pick it (filled for near misses)
}

// DisplayName is the human name of a target: pkg.Func, pkg.Type.Method or the pair.
func (t Target) DisplayName() string {
	n := t.PkgName + "."
	if t.Recv != "" {
		n += t.Recv + "."
	}
	if t.Pair != nil {
		if t.Pair.Shape == "sibling" {
			return n + t.Pair.Enc + "/" + t.Pair.Dec + " (sibling)"
		}
		return n + t.Pair.Enc + "/" + t.Pair.Dec + " (round-trip)"
	}
	return n + t.Name
}

// IsInternalPath reports whether an import path has an internal element.
func IsInternalPath(p string) bool {
	return p == "internal" || strings.HasPrefix(p, "internal/") || strings.HasSuffix(p, "/internal") || strings.Contains(p, "/internal/")
}
