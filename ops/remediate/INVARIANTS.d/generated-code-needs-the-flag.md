# The tool runs generated code only with `--i-know-this-runs-generated-code`

`remediate` compiles and runs the module and model-written patches (`go test`, `go vet`). Without the flag it exits 2
before creating the output directory, replaying anything or calling the model. Everything it runs gets an
allow-listed environment (no key, `GOPROXY=off`), its own process group and a timeout. The README states that real
runs belong in an isolated zone only; the tool does not isolate the file system or the network.

Guarded by `TestRefusesWithoutAcknowledgement` (red/green: no output directory, no model call; the same command with
the flag succeeds in `TestCLIEndToEnd`), `TestModelEnvAllowList`.
Limits: the flag is a gate against accidents, not a sandbox.
