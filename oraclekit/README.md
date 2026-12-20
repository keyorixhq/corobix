# oraclekit

Product-independent oracles for fuzzing third-party Go libraries. Standard
library only, its own module (`github.com/keyorixhq/fuzz-harness/oraclekit`),
no dependency on any product. Each oracle is a small function you call from a
native Go fuzz target (`func FuzzX(f *testing.F)`); it returns an error that
names the broken property, never the input bytes.

| # | Oracle | Entry points | Question it answers |
|---|--------|--------------|---------------------|
| 1 | Determinism | `Determinism`, `DeterminismMap` | Does the same value (or the same map built in another insertion order) always encode to the same bytes? Reports the first differing offset. |
| 2 | Fixpoint | `Fixpoint`, `Codec` | Is `decode(encode(decode(b)))` equal to `decode(b)`? Classifies rejected / documented-lossy / defect. |
| 3 | Chunk invariance | `ChunkInvariance`, `WriterFaults`, `WriterFaultsSilentShort` | Is the result independent of how the reader splits the bytes? Do short and failing writers surface as errors? |
| 4 | Version differential | `Adapter`, `Compare`, `Tally` | Do two builds disagree, and is each disagreement a listed expected difference or a candidate defect? |
| 5 | Metamorphic | `Metamorphic`, `JSONRewrites`, `XMLRewrites`, `YAMLRewrites` | Does a spec-neutral rewrite of the text change the decoded value or error class? |
| 6 | Option matrix | `Enumerate`, `Concurrent` | Do option combinations (zero, extremes) and reused or concurrent instances behave? Run under `-race`. |
| 7 | Generic replay | `Replay` | Over a directory of inputs: leaked goroutines, per-input time against a calibrated multiple of the median, heap growth per window, recovered panics. |

Every function's doc comment ends with what it does **not** verify. Read it
before trusting a green run.

## Wiring a new library in one place

All library-specific knowledge lives in one adapter per library: a decode
function, an encode function and an equality function. Put them in a `_test.go`
file of a small module (see `demos/`), then call the oracles:

```go
c := oraclekit.Codec[any]{
	Decode: func(b []byte) (any, error) { var v any; return v, lib.Unmarshal(b, &v) },
	Encode: func(v any) ([]byte, error) { return lib.Marshal(v) },
	Equal:  oraclekit.SameValue, // canonical rendering, NaN-safe, map-order-safe
}
func FuzzFixpoint(f *testing.F) {
	f.Add([]byte(seed))
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := oraclekit.Fixpoint(c, b).Err(); err != nil { t.Fatal(err) }
	})
}
```

`oraclekit.Render` / `SameValue` give a canonical text form of any Go value
(types included), which is what the equality functions and the version
differential adapter use.

Run a demo against a local clone of the library without touching the demo's
`go.mod`:

```sh
cp demos/yaml/go.mod /scratch/yg1.mod; cp demos/yaml/go.sum /scratch/yg1.sum
go mod edit -modfile=/scratch/yg1.mod -replace go.yaml.in/yaml/v4=/path/to/clone
cd demos/yaml && GOFLAGS=-mod=mod go test -modfile=/scratch/yg1.mod -race .
```

## Demos

Each demo is its own module, pinned to a released version, with
`replace github.com/keyorixhq/fuzz-harness/oraclekit => ../..`.

| Demo | Library | Oracles |
|------|---------|---------|
| `demos/cbor` | fxamacker/cbor/v2 | determinism (with colliding map keys), fixpoint, chunk, writer faults, option matrix, concurrent use, replay |
| `demos/dualcbor` | fxamacker/cbor/v2, two versions | version differential (build with `mkpair.sh`, test with `-tags dualpair`; it builds both versions under different import paths from the module cache; set `GOSUMDB=off` where the checksum database is unreachable) |
| `demos/jsonschema` | santhosh-tekuri/jsonschema/v6 | metamorphic (JSON), chunk, concurrent use of one compiled schema |
| `demos/yaml` | go.yaml.in/yaml/v4 | metamorphic (YAML), fixpoint, determinism of map encoding, chunk, writer faults, replay |
| `demos/pkcs7` | digitorus/pkcs7 | determinism, replay, concurrent use |

Run one fuzz target for a bounded time:
`go test -run '^$' -fuzz '^FuzzMetamorphic$' -fuzztime 40s .`.
Crashers land in `testdata/fuzz/` of the demo, which is git-ignored; do not
commit them.

## Honest limits

- The kit finds disagreements between a library and itself (or a spec-derived
  rewrite, or another version). It cannot tell you the output is right.
- Equality is only as good as your `Equal`. Untyped decoding folds distinct
  inputs together; typed equality hides differences you may care about.
- The text rewrites are conservative and textual. Inputs with exotic syntax
  are skipped rather than rewritten, so they get less coverage, not false
  alarms. A skipped rewrite is invisible unless you count the applied names
  returned by `Metamorphic`.
- Replay thresholds are relative (multiples of a calibrated median), not
  absolute. Machine noise inside the floor is ignored on purpose.
- The oracles run in the fuzz worker process. A library that calls cgo or
  keeps global state needs `-race` and a fresh process to be meaningful.

## False-positive classes seen while building the demos

Classify every hit as one of: **defect**, **hardening** (the library is
inconsistent or unsafe only for contract-violating callers), **expected
difference** (documented, listed in the adapter) or **artefact** (the wiring or
the oracle, not the library). The classes below were all artefacts or
expected differences, and are now handled in the kit or in the demo wiring:

- Numeric type folding: a whole float re-encodes as an integer; compare
  numbers by value (`numNorm` in the yaml demo).
- Documented lossy conversions (time tags, big integers); declare them in
  `Codec.Lossy`.
- Keys that collide after resolution (`0` and `0000`, `yes` and `true`):
  reordering them changes last-wins results; the YAML reorder rewrite skips
  them, and callers feeding duplicate keys must expect order dependence.
- Plain multi-line scalars: indentation and spacing are content, so the YAML
  indentation rewrite skips documents with scalar continuation lines.
- Encoding markers (BOM) and tabs at the start of a stream: parsers differ by
  position; the YAML comment rewrite skips them.
- Rewrites applied to malformed text can repair or break it; use
  `MetaOpts.OnlyValid` for formats with fragile indentation.
- Decoders that ignore the byte count of a short write: a contract-violating
  writer, so only `WriterFaultsSilentShort` reports it, as a non-gating probe.
- A version pair that differs by design is listed once with a reason
  (`Expected{ID, Reason, Match}`); an unlisted difference stays a candidate.

## Red proofs

`go test ./...` in this module includes, for each oracle, a planted bug that
must make the oracle fail and a clean twin that must pass: a map-iteration
dependent encoder (determinism), an encoder that drops the last field
(fixpoint), a decoder that reads only the first `Read` (chunk), a parser that
treats a namespace prefix literally (metamorphic), a toy version pair that
disagrees (version differential), a leaked goroutine and a slow input
(replay). The plants live in the test files only.
