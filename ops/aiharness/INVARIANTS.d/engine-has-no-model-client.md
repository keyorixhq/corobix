# The engine has no model client; the model sees no function body

`engine/` has no model client, no key, no network call for a model and no new
dependency because of this tool, and does not name `ops/aiharness`; removing the tool
leaves the engine unchanged. The tool holds no key either: the model is a command
given by the caller, run with an allow-listed environment. The model input is the
signature, mentioned type declarations, the doc comment, test callers and an optional
note: never the function body, issue trackers or advisories.

Guarded by `TestEngineHasNoModelClient` with `TestModelClientScannerFires`,
`TestToolHasNoNetworkImportAndNoDependency`, `TestPromptNeverHasTheBody` (canaries in
the body and in a comment inside the body; red when the signature keeps the body).
Limits: the scan is a text search of non-test Go files and go.mod/go.sum of the
engine; the callers are matched by name, so a method of the same name can be shown.
