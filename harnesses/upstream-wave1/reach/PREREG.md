# Reachability-weighted fuzz budget: pre-registration

Written and committed before the first run of `reach.py` (2026-11-06). Nothing below was edited after seeing results; results go in `RESULT.md`.

## Question

Can we compute, from the real consumer binaries, whether the library function a harness fuzzes is reachable from untrusted input in Keyorix or DashDiag, and does that change where we spend fuzz time?

## Method (frozen)

1. For each run-wave.sh target `module:Func`, collect the dependency functions the harness code calls (static calls and closures, from the `Fuzz*` function through harness-local helpers, stopping at the first call into a module under test). Modules under test = `primary_mods` of run-wave.sh plus the direct requires of the harness `go.mod`, minus fuzzguard, testify and golang.org/x.
2. Build an RTA call graph over the consumer entry packages at pinned commits: Keyorix `origin/main` (ea076b340): `./server`, `./cli`, `./cmd/keyorix-mcp`, `./cmd/keyorix-k8s-sync`; DashDiag 6bd3706d: `./cmd/dsd`. Extra roots: network roots = functions with an `*net/http.Request`, `http.ResponseWriter`, `*gin.Context` or gRPC `(context.Context, *pb.X)` handler signature; cli roots = `main.main`, `init`, cobra `Run`/`RunE` bodies.
3. Classify per (target, consumer), first match wins:
   - `network-reachable`: a target symbol is reachable from a network root.
   - `file/cli-reachable`: reachable from a cli root only.
   - `linked-not-reachable`: a package of a module under test is in the binary's dependency set but no target symbol is reachable.
   - `not-linked`: no package of the module is in the binary.
4. Weight of a target = max over consumers of: network 4, file/cli 2, linked 1, not-linked 0.25. `budget.py` splits a total fuzz-time budget proportionally to weight.

## Assumptions written down before the run (the "our assumption" column)

| target (harness) | Keyorix | DashDiag |
|---|---|---|
| cbor | network | not-linked |
| goxmldsig, etree-xmldsig-sibling | network | not-linked |
| webauthn-sibling | network | not-linked |
| gomail | file/cli | not-linked |
| groupd:gotenv | not-linked | file/cli |
| groupd:terminfo | not-linked | linked-not-reachable (KFZ-2026-025) |
| jsonschema | file/cli | linked-not-reachable |
| mongoscram | file/cli | not-linked |
| redis | file/cli | not-linked |
| pkcs8 | file/cli | not-linked |
| uritemplate | not-linked | linked-not-reachable |
| yaml | file/cli | file/cli |
| kinopenapi-sibling | file/cli | not-linked |
| digitorus-sibling | network | not-linked |
| dashdiag-libs:cellbuf | not-linked | file/cli |

## Success rule

All three must hold, else the result is recorded as "did not pay off":

1. Coarse agreement >= 80%: on every registry record whose `reachability.keyorix` or `reachability.dashdiag` field can be parsed and whose module maps to a target, the computed coarse class (reachable = network or file/cli, not reachable = linked-not-reachable or not-linked) equals the hand-written one.
2. At least one (target, consumer) cell differs from the assumption table above (we learned something), counted at the four-class level.
3. The run completes on the shared MacBook Air in under 15 minutes per consumer.

## Known limits (declared in advance)

- RTA does not follow `reflect`, plugin loading, or dynamic dispatch through interface values never instantiated in the analysed code; it can under-report reachability. A `linked-not-reachable` result is "not found", not proof.
- Network vs cli is decided by root signature heuristics, not by the real deployment (a config-driven outbound client such as Redis or SMTP is classified by the path from its caller, not by who controls the peer).
- Harness symbols are collected from the pinned harness, consumer graph from the consumer's own module versions; a version difference between the two can hide a renamed function.
