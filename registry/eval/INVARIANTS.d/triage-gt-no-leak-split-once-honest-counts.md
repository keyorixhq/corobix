# Triage ground-truth tooling: no label leak, fixed split, one frozen score per version, honest counts

Standard library only; reads the case and prediction files it is given; the only file it writes is the frozen-part
ledger (append). No network, no model, no crash bytes: a case holds a record id, an input hash and a bounded log
excerpt (4000 chars).

1. **No post-creation field in a model input.** `validate_case` rejects a case whose snapshot holds a key outside
   the six allowed ones or any key (at any depth) naming disposition / cause / review / verdict / label / final /
   status / outcome / resolution, a value that names a cause code or a verdict, and any unknown top-level key.
   `snapshot_sha256` binds the snapshot, so an edit after sealing is caught. Guard: `TestValidatorRejectsPostCreationFields`;
   seen to fail with the leak scan and the key allowlist removed (3 tests red), green restored.
2. **Split is a pure function of the record id** (`split_of`, sha256 bucket < 3077/10000, about 20/65). Adding cases
   never moves one. Stratification by cause is by expectation only; `split_report` prints counts and flags a cause that
   is absent from a part. Guard: `TestSplit` (pinned ids).
3. **Frozen part scored once per prompt version.** `claim_frozen` appends to the ledger under an exclusive lock before
   any score is computed and refuses a second claim of the same version; an unreadable ledger refuses (fail closed);
   `--part all` counts as frozen. A missing prediction is refused before the claim is spent. Guard: `TestFrozenLedger`;
   seen to fail with the check disabled (3 tests red).
4. **Counting.** UNK cases are never scored right or wrong (reported apart); weak labels are scored in their own block;
   every rate goes through `rate()` and carries k/n plus an exact Clopper-Pearson 95% interval, n = 0 prints no rate;
   lost-finding is printed with its positives count, noise-removed beside it, and the "report, not a gate" sentence
   while positives < 20. Guard: `TestGoldenHandComputed` (numbers computed by hand from the synthetic fixture),
   `TestIntervals` (closed forms); the UNK-as-ordinary mutation turns `test_dev` red.

Limits: see registry/eval/README.md ("What these checks do not verify").
