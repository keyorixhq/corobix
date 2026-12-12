# A patch stays inside non-test module code, and the original module is never modified

The reply is data. A patch is rejected (`patch-rejected`) unless every file is a non-test `.go` file inside the module,
not the harness file and not under `testdata`; `go.mod`, `go.sum`, `..` and absolute paths fail the same rule. Patches
are applied only to a fresh copy; the pristine replay and every attempt use copies, so the module given by `--module`
is byte-identical after any run.

Guarded by `TestFileScopeRuleRedGreen` (red: with the rule replaced by "allow all" a patch that makes the harness
return early becomes a `verified-fix`; green: it is `patch-rejected`), `TestScopeRuleTable`,
`TestOriginalNeverModifiedRedGreen` (red: with the copy replaced by a link to the original the original changes, so the
tree hash check fires; green: `TestScenarios` hashes the tree before and after every case).
Limits: the scope rule is on patch paths; code in an allowed file can still do anything when run, which is what the
isolated zone is for.
