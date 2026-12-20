// Package oraclekit is a product-independent kit of correctness oracles for
// third-party Go libraries. Every oracle needs only the library's public API:
// the caller wires a decode/encode function pair in one place and calls the
// oracle from a native Go fuzz target (or a plain test).
//
// Oracles:
//
//	Determinism      same value encoded N times / via permuted maps => same bytes
//	Fixpoint         decode(encode(decode(b))) == decode(b), encode idempotent
//	ChunkInvariance  same bytes through differently chunked readers => same result
//	WriterFaults     short and failing writers must surface an error
//	Metamorphic      semantics-preserving text rewrites => same value or error class
//	OptionMatrix     option-combination enumeration, shared-instance concurrency
//	Replay           corpus replay with goroutine, wall-time, heap, panic checks
//	Compare          two builds of one library through an adapter interface
//
// Each oracle returns an error describing the first violation, or nil. An
// oracle never reports input bytes, only offsets, lengths and names, so its
// messages are safe to log. The doc comment of every oracle states what it
// does NOT verify; read it before trusting a green run.
//
// The package uses only the standard library.
package oraclekit
