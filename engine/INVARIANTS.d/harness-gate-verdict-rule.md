# The harness gate: one verdict rule, a rejection is never a result about the code

`gate.Gate` gives a generated harness `pass` only when A (compiles), B (no self-crash) and C (reach) are ok;
otherwise `compile-error`, `harness-fault` or `no-reach`. D (against a human harness) is information and never
changes the verdict. `harness-fault` needs the first frame that is not runtime/testing in a generated file; a
panic whose first frame is in the target is `target-fail` and passes B. A rejected harness is not fuzzed
(`harness.ApplyGate` sets status `rejected`, note `harness gate: <verdict>: <first error>`) and is listed under
"REJECTED by the harness gate" in the text report and `gate_rejected` in the JSON: never as a finding, never as
"no bugs found". The gate only turns `validated`/`unchecked` into `rejected`; it never changes `seed-crash`,
an earlier `rejected`, or a passing harness's status or note. The result holds counts and names, no source text
and no input bytes.

Guarded by `gate.TestGateVerdicts`, `TestDiffAgainstHumanHarness`, `TestDifferenceNeverRescuesARejection`,
`TestResultCarriesNoSourceOrInput`; `harness.TestApplyGateKeepsPassingHarnessesAsTheyWere`,
`TestApplyGateRejectsAndSaysWhy`, `TestApplyGateNeverTouchesTheStatusOfWhatValidateAlreadyDecided`;
`cmd/crbx-fz.TestHarnessLineUnchangedWithoutGateAndOnlyExtendedWithIt`, `TestPrintQuickShowsGateRejectionsAsNotChecked`.
Limits: the production runner (`harness.ExecGateRunner`) was not executed (it runs generated code: server day);
reach is package-wide (a statement run at package initialisation counts); a failed replay with no frame and a
failed coverage run are both reported as `no-reach` ("reach not shown"); the human-harness match is by name, the
type of a method receiver is not resolved; oracle quality is not seen (a harness can reach code and check nothing).
