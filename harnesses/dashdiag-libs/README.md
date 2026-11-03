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
