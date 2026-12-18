# bump-check: leads only, digests only, nothing fetched, replay gated

`bumpcheck.Check` / `Main` / `Markdown` / `WriteJSON` (`crbx-fz bump-check`), built on `vdiffplan.Select`/`Resolve` and `vdiffsweep.Main`:

1. A difference is a lead for a person, never a verdict: the Markdown carries the lead line once, vdiff's class names are
   renamed without a judgment (`old-fails-new-returns`, `old-returns-new-fails`, `result-differs`), and the words
   "regression" and "fixed" appear in no output.
2. Input bytes, input names and crash/panic text appear in no output (stdout, `bump-check.json`, `.md`, `targets/<id>.json`);
   a differing input is named by its 12-digit SHA-256 prefix only.
3. Nothing is fetched: a tree that is not under `--trees` is the state `tree-missing`; `--git-diff` runs local `git show` only;
   the replay runs with `GOPROXY=off` (vdiffsweep).
4. Replaying runs third-party code: it needs `GATE=ALLOW` (checked here and again by vdiffsweep); a run that replays nothing
   (tree missing, no inputs, no targets) needs no gate.
5. Exit 0 whatever the replay found; 1 only with `--fail-on-diff` and a module in the state `differs`; 2 when the tool fails.
6. Same input, same bytes: no time stamps, durations or hashes of replay output; all lists are sorted. `--out` must be new or empty.
7. A module replaced in go.mod is never replayed (the require line is not what is built); the replay is old = pinned tree,
   new = `--against` tree, also for a downgrade.

Guarded by `cmd/crbx-fz.TestBumpCheckStates`, `TestBumpCheckOutputHasDigestsOnly`, `TestBumpCheckIsDeterministic`,
`TestBumpCheckWordsALeadNeverARegression`, `TestBumpCheckExitCodes`, `TestBumpCheckReplayNeedsTheGate`,
`TestBumpCheckOutMustBeNewOrEmpty`, `TestBumpCheckGitDiff`; `bumpcheck.TestChangesAndKinds`,
`TestDowngradeReplaysOldAsPinnedAndNamesNoVerdict`, `TestReplacedModuleIsAnErrorRowNotAReplay`.
Watched red (ETBUMP1): gate removed in bumpcheck AND vdiffsweep (the second layer alone keeps the first mutation green),
class renaming off, a time stamp in the JSON, an input name in a reason, the tree check removed.
Limits: only inputs we already keep are replayed, and a difference is seen only where an input reaches changed code (see the
vdiff-focus invariant); a new branch in the new version is not seen; the production runner (`ExecRunner`) and a real library
were not exercised; the replay needs the tree layout of `go mod download`; `Changed functions reached` is summed over targets.
