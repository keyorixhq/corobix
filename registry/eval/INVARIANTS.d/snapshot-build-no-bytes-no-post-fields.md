# Snapshot build: no input bytes, no post-creation text, basis outside the case

- `build_snapshots.py` never prints or stores input bytes; an input is kept only as `sha256:` of the file.
  Proof: `test_build_snapshots.TestReplayEndToEnd` (the stored file contains a marker string; the side file never does).
- Every log line goes through `fz_scrub.scrub` plus the extra rules in `scrub_log`. The repo scrubber alone keeps a
  `int64(5)` fuzz-v1 body line and a 16-byte hex run (checked red); `TestScrub` is green only with the extra rules.
- `commit_basis`, `status` and the replay detail live only in `snapshots-meta.jsonl`; a case carries none of them.
- `assemble` runs `triage_gt.validate_case` (leak scan) on every case and writes nothing when one is flagged
  (`TestAssemble.test_assemble_validates...`: red with a log naming the verdict, green after it is removed).
- `replay` refuses to start under 3 GiB free (exit 2, side file untouched) and removes worktree and Go cache in `finally`.
