# Run telemetry holds no input bytes, command output, environment or argument values

Everything written under a telemetry directory goes through `telemetry.Writer` or
`telemetry.NewManifest`. The command line is kept only as `SanitizeArgs` returns it;
event and result text is held to the character sets and lengths of `telemetry/schema.go`;
a field with a secret-like name has its value dropped. A new field that carries text
from outside needs such a limit, a line in `Validate`, and a new schema number.

Guarded by `telemetry/telemetry_test.go` (`TestSanitizeArgs`, `TestWriterRefusesFreeText`,
`TestGoldenVector`, `TestValidate`) and `cmd/crbx-fz/record_test.go` (`TestRecordRunsCommand`).
Limits: `docs/design/2026-12-11-run-telemetry-schema.md`, "What is never recorded".
