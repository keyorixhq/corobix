// Package target holds the plain data crbx-fz stages pass to each other: the
// functions discovery picked, their parameters and detected encode/decode pairs.
// It has no persistence on purpose: crbx-fz does not keep a store of its own,
// results live in the corobix registry, and stage output is JSON on stdout.
package target

// Param describes one parameter of a fuzzed function in a form the harness
// generator can render without needing go/types again.
type Param struct {
	Name    string  `json:"name"`
	Kind    string  `json:"kind"`             // bytes string strings reader int uint bool float ctx anyptr struct ptrstruct oid cert certs certpool stdint
	Type    string  `json:"type,omitempty"`   // Go type text, target package qualified as "target."
	Fields  []Param `json:"fields,omitempty"` // for struct kinds: exported fields we can fill
	Payload bool    `json:"payload,omitempty"`
	// Variadic marks the last parameter of a variadic function: the harness
	// passes the slice with "...". Kind "strings" with a slice Type.
	Variadic bool `json:"variadic,omitempty"`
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
}

// Target is one function (or round-trip pair) crbx-fz decided to fuzz.
type Target struct {
	ID      string `json:"id"` // stable, human: pkg.Func or pkg.Type.Method
	PkgPath string `json:"pkg_path"`
	PkgName string `json:"pkg_name"`
	PkgDir  string `json:"pkg_dir"` // absolute
	File    string `json:"file"`    // absolute path of the declaration
	Line    int    `json:"line"`
	Name    string `json:"name"`
	Recv    string `json:"recv,omitempty"`
	RecvPtr bool   `json:"recv_ptr,omitempty"`
	Ctor    string `json:"ctor,omitempty"`
	CtorPtr bool   `json:"ctor_ptr,omitempty"`
	CtorErr bool   `json:"ctor_err,omitempty"`
	// Producer is the exported function that builds the receiver from input
	// (Parse, Decode, ...). A chained target runs Producer on part of the fuzz
	// input and then calls the method on what it returned.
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
	Skipped      string   `json:"skipped,omitempty"` // why discovery did not pick it (filled for near misses)
}

// DisplayName is the human name of a target: pkg.Func, pkg.Type.Method or the pair.
func (t Target) DisplayName() string {
	n := t.PkgName + "."
	if t.Recv != "" {
		n += t.Recv + "."
	}
	if t.Pair != nil {
		return n + t.Pair.Enc + "/" + t.Pair.Dec + " (round-trip)"
	}
	return n + t.Name
}
