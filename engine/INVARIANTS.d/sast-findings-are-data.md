# SAST findings are data: never executed, no source bytes

`sast.Read` / `sast.Parse`, `sast.Candidates`, `sast.Compare` and `crbx-fz sast ingest|compare` only parse
SARIF and unified diffs. Nothing in a SARIF file or a patch is executed or expanded; the `snippet`,
`contextRegion` and code-flow texts are never read, so a finding holds tool, rule, level, module-relative
file, line range and a one-line message (at most 400 bytes, module path scrubbed in candidates), never source
bytes. A location outside the module root (absolute path elsewhere, `..`, remote or non-file URI) refuses
the whole file; a diagnostic names the tool, result index, rule and file, never message text.

`ingest` and `compare` write nothing, except the new file given with `--candidates` (never overwritten) and,
with `--run`, the new scanner output at `--sarif`. A scanner (`gosec`, `semgrep`, nothing else) runs only
through `sast.Run` and only when the user passes `--run`: allow-listed environment (no tokens, no proxies,
`GOPROXY=off`), a timeout, stdout to the file, stderr dropped, semgrep only with a local rules path.

Guarded by `sast.TestNoSourceBytes`, `sast.TestErrorRules`, `sast.TestRunEnvironmentIsAllowListed`,
`sast.TestRunTimeoutAndRefusals`, `cmd/crbx-fz.TestSastIngestAndCompareAreReadOnly`,
`cmd/crbx-fz.TestSastCandidatesFileIsTheOnlyWrite`, `cmd/crbx-fz.TestSastRunIsOptIn`; each was seen to fail
against a mutated implementation.
Limits: the scanner itself (a real gosec or Semgrep) is third-party code and is not sandboxed by `Run`; run it
in an isolated zone. The message text is the tool's own and may quote code the tool chose to put in it.
Seen/not-seen is line overlap, not proof that the finding is about the planted defect.

## Addendum 2026-12-16: `sast-import`, marks, function names, export

`crbx-fz sast-import` is read only (`TestSastImportPrintsCandidatesAndWritesNothing` snapshots the tree) and
prints no message text and no path outside the module. Parsing refuses more than 200000 results
(`TestHugeDocuments`). Function names are identifiers only, from SARIF `logicalLocations` or from `go/parser`
on the module's own files, never text (`TestLogicalLocationFunction`, `TestResolveFuncs`). Export rows carry
no message, source or absolute path (`TestFeaturesCarryNoSourceOrMessage`). Duplicates of fuzz findings are
flagged, not dropped (`TestDedupeAgainstFuzz`). Each was seen red against a mutated implementation. Not
verified: real scanner SARIF beyond the invented documents.
