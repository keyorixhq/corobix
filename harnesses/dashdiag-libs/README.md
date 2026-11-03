# dashdiag-libs harness

Standalone fuzz module for third-party libraries DashDiag hands attacker-influenceable
bytes to. First (and so far only) target: `github.com/prometheus-community/pro-bing`
v0.9.1, the ICMP ping library DashDiag's network collectors use
(`internal/collectors/network_quick.go`, `network_deep.go` in
`github.com/keyorixhq/dashdiag`).

## Scope

DashDiag pings hosts (default gateway, `8.8.8.8`, operator-specified targets) as part
of routine network diagnostics. ICMP is connectionless and trivially spoofable by
anything on-path or on the same broadcast domain, so a malicious/compromised host or a
machine-in-the-middle can inject an ICMP "reply" with attacker-chosen bytes that
pro-bing parses. `fuzz_probing_test.go` fuzzes the real parsing call
(`golang.org/x/net/icmp.ParseMessage`, pinned by pro-bing's own `go.mod`) that
pro-bing's unexported `processPacket` invokes unconditionally on every received
datagram — see that file's doc comment for the full call-path trace and review notes.

`probing_version_pin_test.go` keeps `github.com/prometheus-community/pro-bing` itself
as a real, machine-checked dependency (not just a version number in a comment) by
deriving the fuzz targets' hardcoded receive-buffer-length constants from pro-bing's
actual exported `Pinger` default.

## Running

```
go test ./...                                    # seed corpus + unit tests
go test -run FuzzICMPParseMessage -fuzz FuzzICMPParseMessage -fuzztime 90s -parallel 2 .
go test -run FuzzICMPParseMessageFixedLength -fuzz FuzzICMPParseMessageFixedLength -fuzztime 90s -parallel 2 .
go test -run FuzzICMPParseMessageAfterIPv4HeaderStrip -fuzz FuzzICMPParseMessageAfterIPv4HeaderStrip -fuzztime 90s -parallel 2 .
```

No network sockets are opened by any target here — everything is fed as in-memory
`[]byte` directly into the library parsing function.

## dashdiag-libs harness (research, not yet on the active rig)

Standalone fuzz module for `github.com/modelcontextprotocol/go-sdk` v1.8.0
(pinned exactly at the version DashDiag's `go.mod` requires), targeting the
JSON-RPC 2.0 message decode path and the typed-tool-input-argument decode
path as used by `dsd mcp` (`cmd/mcp.go` in the `dashdiag` repo, not vendored
here — the five input structs in `dashdiag_types.go` are hand-copied from
that file with a citation comment, since `dashdiag` is a private, closed
repo this harness cannot depend on via `go.mod`).

Package: `dashdiaglibsfuzz`.

### What this characterizes

`dsd mcp` runs an MCP server over stdio (`mcp.NewServer` + 5×
`mcp.AddTool` + `srv.Run(ctx, &mcp.StdioTransport{})`). Two layers decode
untrusted bytes before a tool handler ever runs:

1. The JSON-RPC 2.0 envelope (`internal/jsonrpc2.DecodeMessage`): method,
   id, params shape, batch-vs-single, framing.
2. The typed tool-argument decode (`mcp.AddTool`'s generated wrapper in
   `mcp/server.go`'s `toolForErr`): JSON Schema validation
   (`github.com/google/jsonschema-go`, inferred from the Go struct's `json`/
   `jsonschema` tags) followed by `internaljson.Unmarshal` into the concrete
   struct.

Two fuzz targets exercise these through the SDK's real, exported,
in-process entry points — no real sockets, no subprocess:

- `FuzzMCPToolArguments` — a real `mcp.Client`/`mcp.Server` pair connected
  over `mcp.NewInMemoryTransports()` (backed by `net.Pipe`), calling
  `ClientSession.CallTool` with fuzzer-controlled `arguments` JSON against
  each of the 5 real dsd tool input shapes. Exercises schema validation
  (missing required fields, wrong types, unknown extra fields — the
  inferred schema sets `additionalProperties: false` and marks every
  non-`omitempty` field `required`) and the segmentio-json-backed decode
  into the concrete struct.
- `FuzzMCPJSONRPCFrame` — a real `mcp.Server` connected over an
  `mcp.IOTransport` backed by two `io.Pipe`s, fed raw fuzzer bytes as a
  single wire frame. Exercises `jsonrpc2.DecodeMessage` directly: invalid
  JSON, missing `method`, wrong `id` type, `params` as an array, batch
  arrays, and deep nesting.

### Key finding this harness is built to characterize (from source reading, not fuzzing)

The SDK's `internal/jsonrpc2.Connection.handleAsync` (in
`internal/jsonrpc2/conn.go`) invokes `c.handler.Handle(ctx, req.Request)`
inside a bare `go func() { ... }()` with **no `recover()`** anywhere in that
call chain (confirmed: zero `recover()` occurrences in any non-test file
under `mcp/` or `internal/jsonrpc2/`, `internal/json/`). A panic anywhere in
message decode, JSON Schema validation, or a registered tool handler is
therefore NOT contained to the single request — it crashes the whole
process. `dashdiag`'s own `cmd/mcp.go` (`runMCP`) installs no recovery of
its own and relies entirely on the SDK. This harness's fuzz targets are
looking for an input that reaches that unrecovered path; `go test -fuzz`'s
own crash detection (a subprocess panic/crash) is the oracle for it, not
anything this harness computes itself.

Separately confirmed from source (not something this harness needed to
fuzz for, since it's an unconditional code-path property): `internal/json`
wraps `github.com/segmentio/encoding/json` (NOT stdlib `encoding/json`, NOT
`encoding/json/v2`) with its own pre-pass depth scanner
(`internal/json/json.go`, `checkMaxDepth`, `defaultMaxDepth = 1000`) run
before every `internaljson.Unmarshal` call in the SDK — this is the layer
that answers the nesting-depth question, and it's applied uniformly to the
top-level envelope, `params`, and tool `arguments`.

Run the tests: `GOWORK=off go test ./...`
Run a fuzz target:
`GOWORK=off go test -run='^$' -fuzz='^FuzzMCPToolArguments$' -fuzztime=90s -parallel=2 .`
`GOWORK=off go test -run='^$' -fuzz='^FuzzMCPJSONRPCFrame$' -fuzztime=90s -parallel=2 .`

Not yet wired into `run-fuzz.sh`'s rotation — this is a first pass.

## gopsutil (v4.26.10, DashDiag migrated from v3.24.5)

DashDiag moved from the end-of-life `gopsutil/v3` v3.24.5 to `gopsutil/v4`
v4.26.10 (dashdiag branch `deps/gopsutil-v4`). Pinning the EOL major had hidden
already-fixed bugs: of the six v3 panics this harness found, five are gone in v4.

- `gopsutil_v4_fuzz_test.go` — six ported targets plus
  `FuzzDashDiagNetworkCollectPath`, which mirrors the three calls
  `NetworkCollector.Collect` makes (interfaces, IOCounters, Connections("tcp"))
  with `HOST_PROC` pointed at fuzz-controlled files, then the `cachedJSON`
  marshal/unmarshal round trip. The collector itself is in an `internal/`
  package of another module, so its call sequence is mirrored, not imported.
- `gopsutil_v4_guard_test.go` — regression guards for the five fixed panics
  (assert no panic and a sane return), positive controls proving the parsers are
  reached, and `TestKnownOpenV4_ZoneinfoBlankLine`.
- `gopsutil_fuzz_test.go` — the original v3 harness, now behind the
  `gopsutil_v3` build tag, kept as the red-proof reference.
- `scripts/redproof-gopsutil-v3.sh` — runs the guards against v3.24.5 and
  requires all five to fail and all positive controls to pass.

Known-open, not fixed, not reported upstream: `mem.calculateAvailVmem` indexes
`fields[0]` on a blank `/proc/zoneinfo` line (only on kernels whose
`/proc/meminfo` lacks `MemAvailable`). DashDiag never reaches it. The fuzz target
tolerates exactly that fingerprint (index out of range + `calculateAvailVmem`
in the stack) and nothing else.

```
docker run --rm -v "$PWD":/src -w /src golang:1.27 go test -run 'TestGuardV4|TestPositiveControl|TestKnownOpenV4' .
docker run --rm -v "$PWD":/src:ro -w /src golang:1.27 sh scripts/redproof-gopsutil-v3.sh
docker run --rm -v "$PWD":/src -w /src golang:1.27 go test -run '^$' -fuzz '^FuzzDashDiagNetworkCollectPath$' -fuzztime=10m -parallel=2 .
```
