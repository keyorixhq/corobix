# compare reads result files only, never runs a tool, never prints a rate without n

`ops/compare` is standard library only; it imports nothing of the engine and the engine does not name it.
It opens the files it is given (`defects.tsv`, `sast compare --json`, `sastllm eval --json`, plant
`results.tsv`/`controls.tsv`, a review file), starts no process and writes only the new files given with
`--json-out` / `--md-out` (never overwritten). Of the plant file only the columns defect, gen, lib and outcome
are read: the detail column, logs and crash inputs are never opened, so defect ids, fixed outcome words and
file:line are all the output holds. An id or location with odd bytes refuses the file; a result for a defect
that is not in the defect list refuses the run (wrong defect set).

Counting: `not-run` (a plant `harness-error`/`skip`/`control-failed`/`wrong-marker`, a failed control, a defect
absent from an input) is left out of n and never counted as `missed`. A defect the model dropped is
`dropped-by-llm`, shown apart from a SAST miss. Every percentage is produced by one function and carries
`k/n` and an exact Clopper-Pearson 95% interval; n = 0 prints no percentage. No method is called better;
paired exact (sign / McNemar) p-values with the discordant counts are printed beside every pair.

Guarded by `TestNotRunIsNotMissed`, `TestNoPercentWithoutN`, `TestHandComputed`, `TestNoInputBytesAndStrictInputs`,
`TestOnlyReadsFiles`; the first two were seen to fail against a mutated implementation (n taken as all defects;
rate formatted without k/n).
Limits: SAST "found" is line overlap, not proof the finding concerns the defect; "unlabelled" SAST findings are
not false positives and are not used; the fuzz column cannot tell a seed kill from a fuzz kill; a review
"partial" is counted as unsure, not found; with about 20 defects the tests have little power.
