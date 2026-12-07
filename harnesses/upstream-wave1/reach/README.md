# reach: reachability-weighted fuzz budget

Which fuzz targets can untrusted input actually reach in Keyorix and DashDiag, and how should a fuzz-time budget be split because of it.

- `reach.py run --keyorix DIR --dashdiag DIR` builds the call graphs (needs both repos checked out at the commits to analyse, Go, and the module cache for golang.org/x/tools) and writes `registry/index/reachability.json` (about 2 min on a laptop, 3.5 GB peak). The per-target record has the class per consumer, the entry point, path length and an abbreviated path, plus a `refined` class that ignores trivial methods and reflect paths.
- `reach.py check` compares the index with the hand-written `reachability` fields of the registry records. Treat disagreements as review prompts, not corrections: reachable in the graph is not the same as attacker-controlled (see RESULT.md).
- `budget.py --total 6h [--only REGEX] [--floor 3m] [--jobs N]` splits a total fuzz time by weight (network 4, file/cli 2, linked-not-reachable 1, not-linked 0.25) and prints one `run-wave.sh --only '<regex>' --fuzztime <t>` line per fuzztime tier. `run-wave.sh` itself is unchanged: it takes one `--fuzztime` per invocation, so the tiers are separate invocations.
- `PREREG.md` is the frozen method and success rule; `RESULT.md` is the outcome (the rule was not met: see there).
- `python3 test_budget.py` runs the allocation tests.

Re-run `reach.py run` after a consumer bump or a harness change; the index records the consumer commits it was built from.
