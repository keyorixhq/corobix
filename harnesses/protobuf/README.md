# protobuf harness (research, not yet on the active rig)

Standalone fuzz module for google.golang.org/protobuf v1.36.12, targeting
Keyorix's OWN generated gRPC message types
(`github.com/keyorixhq/keyorix/server/proto/pb`, pulled in via a local
`replace` in go.mod) plus two small synthetic types (`OneofProbe`,
`AnyProbe`, `RecursiveProbe` in `probes.go`, built via `descriptorpb` +
`dynamicpb` -- no protoc needed) standing in for `oneof`/`Any`/recursive
constructs Keyorix's real `keyorix.proto` does not currently use.

Unlike the other harnesses in this repo (pkcs7, timestamp, WebAuthn, JWT,
SAML/goxmldsig), protobuf is a mature, continuously OSS-Fuzzed target, so
this harness's fuzz target deliberately feeds raw bytes with no structural
generator -- protobuf's TLV wire format is naturally mutation-tractable, so
random bytes fuzz better here than they do for XML/JSON/PEM-shaped targets.
The generator/structural effort instead went into targeted demonstration
tests (`fuzz_test.go`) and an amplification probe (`amplification_test.go`)
characterizing consumer-facing semantics (unknown-field round-tripping,
oneof multi-alternative wire behavior, Any type-URL checking, deep-nesting
recursion limits) that blind fuzzing would not usefully surface on its own.

Run the tests: `go test ./...`
Run the fuzz target: `go test -run='^$' -fuzz='^FuzzKeyorixMessageUnmarshal$' -fuzztime=90s .`

Not yet wired into `run-fuzz.sh`'s rotation -- this is a first pass, not
production rig integration.

Caveat: `go.mod`'s `replace github.com/keyorixhq/keyorix =>` points at an
absolute local path (`/Users/abeshkov/proj/keyorix`) so this harness can
reach Keyorix's real generated `pb` types without vendoring them. This repo
has no CI that builds `harnesses/*` modules, so it doesn't break a build --
but `go test ./...` in this directory will only work on a checkout with
Keyorix cloned at that exact path. Point the `replace` at your own checkout
to run it elsewhere.
