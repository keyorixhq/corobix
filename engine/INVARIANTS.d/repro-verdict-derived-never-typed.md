# A reproduction verdict is derived from runs and fails, and a bare phrase is not one

`repro.Derive` is the only place that turns records (runs and fails per function, failure class, input hash and mode)
into a verdict (deterministic, transient, load-dependent, not-reproduced with the rule-of-three bound 3/n,
failed-unsettled for a failure the rule cannot name, legacy for an old record). `Verdict.Validate` recomputes the kind
and the bound from the per-mode runs and rejects a verdict whose kind or bound was typed; a verdict without runs or
modes does not validate. `ValidatePhrase` rejects "not reproducible" and "unknown-flaky" (with or without a tail) and
a "not reproduced" that names no mode or no runs. Records name an input by hash and hold no input bytes.

`repro.CanClose` is the closing rule of the contract (section 8): a protocol or timing finding is not closed on a
verdict without cold-input and starved runs, with at least 300 starved runs; any failure in any mode, and a legacy
record, keep the finding open.

`confirm.Reproduce` replays in the single-input form and refuses to count a run that never ran the input (a `-run`
that matches nothing exits 0) or that did not build as "did not reproduce"; it returns an error and no records.

Guarded by `repro.TestCanCloseProtocolNeedsColdAndStarved`, `TestPhrases`, `TestHandTypedVerdictRejected`,
`TestDerive`, `TestSchemaMatchesCode`, `confirm.TestReproduceDefaultMatrix`, `TestReproduceInputNotFoundIsNotClean`,
`TestReproduceBuildFailureIsAnError`, `TestReplayLines`; the closing rule (starved and cold checks), the phrase
rejection (both layers) and the single-input form and input-found check were each seen to fail with the defect put in.
Limits: the tests use a fake `go` runner, not a real fuzz harness; the schema is kept equal to the Go checks for
modes, version and field names only (patterns are not compared); `CanClose` trusts the records it is given (it cannot
tell that a starved record was really run starved); starved mode itself is not in the engine (it lives in `ops/`).
