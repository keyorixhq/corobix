# The vdiff sweep driver writes features only, runs one gated row at a time, and a dry run runs nothing

`vdiffsweep.Main` / `Features` (`crbx-fz vdiff-sweep`), `vdiffplan.Resolve` / `CacheNewest`, `vdiff.PickSamples` / `NoteCap`:

1. A result record holds the outcome class, counts, per-class counts, 12-digit input digests, reach/focus counts and a
   hash of the report: never an input, an input name, crash or panic text or the child's stderr (dropped).
2. A real run needs `GATE=ALLOW`; `--dry-run` runs and writes nothing (not even the output directory).
3. Rows run one at a time, each under its own budget; a timeout is a recorded outcome, the sweep goes on.
4. A row with a record is not run again; a target id that is not `[A-Za-z0-9][A-Za-z0-9._-]*` is refused (no path traversal).
5. The child runs with `GOPROXY=off` and the driver never passes `--latest`; `vdiff-plan --newer` reads directory names only.
6. The focus cap never changes the set of differences and always reports a cut.
7. A difference is a lead for a person to read, not a finding.

Guarded by `vdiffsweep.TestRecordsHoldFeaturesOnlyAndNeverInputOrCrashText`, `TestRealRunNeedsTheGate`,
`TestDryRunRunsAndWritesNothing`, `TestResumeSkipsRowsWithARecord`, `TestBudgetKillsTheRowAndTheSweepGoesOn`,
`TestRowsWithoutRunIDOrWithUnsafeIDAreRefused`, `TestPassesNewerAndFocusFlagsAndNeverLatest`;
`vdiffplan.TestRunIDMapsFuzzFunctionToDiscoverID`, `TestCacheNewestSkipsPrereleasesAndEscapes`;
`vdiff.TestPickSamples`, `TestNoteCapAddsOnlyTheCutFields`; `cmd/crbx-fz.TestVdiffSweepEndToEndOnTheFixture`.
Each was watched red on a mutation of the code it guards (see the EVDIFF3 report).
Limits: the production runner (`ExecRunner`, process-group kill) is not exercised by a test; the name match of
`FuzzXxx` to `Xxx` is not checked against the fuzz function's body.
