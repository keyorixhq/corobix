# Recall benchmark

20 Go-library bugs that were fixed and published, each with the last vulnerable version, the first fixed version, the entry point and the bug class. The question it answers: given a library at the vulnerable version and no hand-written harness, does a fuzzing tool find the bug the advisory describes?

- `RECALL-BENCHMARK.md`: method, the summary table, one entry per bug (advisory IDs, fix commit, why it is or is not reachable by a fuzzer), what was considered and left out, and how to score a run.
- `benchmark.json`: the same 20 entries as data (`module`, `vulnerable_version`, `fixed_version`, `entrypoint`, `class`, `advisory_ids`, `urls`, `harness_reachable`).

**Status.** Built on 2026-11-06 from public sources only (GitHub Advisory Database, vuln.go.dev, the fixing commits). `verified` means the advisory, the vuln DB entry (or its absence) and a fix reference exist. It does **not** mean the bug was reproduced at `vulnerable_version`: that, and the fuzzing run itself, are the benchmark's job and have not been done. `harness_reachable` is a judgement from the advisory text (17 yes, some with conditions, 3 unsure), not a result.

Scoring rule, in short: a hit is a finding of the matching class whose top frame is inside the advisory's affected function, reproduced by replay and absent at `fixed_version`. A crash elsewhere is a separate finding, not a hit. Report recall per class and keep the `unsure` entries separate so they do not hide misses.
