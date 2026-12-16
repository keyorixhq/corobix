# vdiff focus and vdiff-plan are additive, read-only and never carry input bytes

`vdiff.ChangedFuncs` / `ParseProfile` / `Reached` / `ApplyFocus` / `RunCover` and `vdiffplan.Select` / `Main`
(`crbx-fz vdiff --focus`, `crbx-fz vdiff-plan`):

1. Focus only adds fields (`focus`, `reaches_changed`) and reorders the differences; the set of differences, the
   exit code and a report without focus (text and JSON) stay as they were.
2. A difference is a lead for a person, not a finding; the plan lists "worth a look", it does not claim a defect.
3. Input bytes appear in no output: inputs are named by file name and digest, kept inputs are only counted.
4. `vdiff-plan` reads files only (go.mod, the target list, the newer-version list, directory listings) and
   replays nothing; the only network use is `--live`, which the tests never call.

Guarded by `vdiff.TestChangedFuncs` (comment-only edits are not changes), `vdiff.TestReached` (a block with count 0 is
not reach), `vdiff.TestApplyFocusOrdersAndAddsOnly`, `vdiff.TestRunCoverMapsInputsToChangedFunctions`,
`vdiffplan.TestPlanSelectsOnlyTargetsPinnedBehind` (also: no input bytes in the output),
`vdiffplan.TestPlanTSVIsDeterministicAndHasTheColumns`, and `cmd/crbx-fz.TestVdiffFocusOrdersDifferencesByReach`.
Each was watched red on a mutation of the code it guards (see the EVDIFF1 report).
Limits: reach is by statement coverage of the pinned build on lines, so a function with no statements is never
reached; a changed type, constant or variable is not listed; the liveness of `--live` is not tested.
