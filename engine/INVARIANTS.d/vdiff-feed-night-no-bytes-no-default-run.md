# vdiff-feed and vdiff-night: no input bytes in output, the night runs nothing unless gated

`vdiff.Collect` / `Decide` / `WriteKept`, `crbx-fz vdiff-feed`, `vdiffnight.Drive` / `Main` (`crbx-fz vdiff-night`):

1. Input bytes appear in no report: an input is named by a 12-digit SHA-256 prefix (also its file name in the kept
   corpus); `vdiff-night` only counts corpus files and never opens them.
2. The kept corpus is exactly the inputs that reach changed code in at least one build; an input with no profile
   counts as reaching nothing. Without `--out` nothing is written; `--out` must be a new or empty directory and never
   a source corpus (nothing is overwritten).
3. `vdiff-night` is a dry run by default: it stats directories and prints the commands, and the runner is never
   called. `--run` needs `GATE=ALLOW` or it is exit 2. The replay runs with `GOPROXY=off`; the package opens no network
   connection. A target id that is not one path element is skipped.
4. A difference is a lead for a person, not a finding. `library_version` in a finding record is one short token, optional,
   and is never guessed.

Guarded by `vdiff.TestDecideKeepsOnlyInputsThatReachChangedCode`, `vdiff.TestFeedReportHasNoInputBytesAndWriteKeptIsDigestNamed`,
`cmd/crbx-fz.TestVdiffFeedKeepsOnlyInputsThatReachChangedFunctions`, `vdiffnight.TestDryRunRunsNothing`, `vdiffnight.TestMainGate`,
`finding.TestLibraryVersionIsRecordedAndChecked`, `registry test_intake.FindingIntake.test_library_version_is_kept_and_checked`.
Each was watched red on a mutation of the code it guards (EDUAL2 report: keep-all, dry run calls the runner, gate removed,
version check removed in Go and in Python, non-empty output accepted).
Limits: reach is by statement coverage on lines (see vdiff-focus invariant); the real `--run` (a process runner) and the
live proxy-free replay on real libraries were not exercised; the `vdiff-feed` test uses an invented fixture module.
