### Documentation

- `experiments/go-magma/gap-rows/` adds 62 candidate rows (58 usable) for eight bug classes that the Go Magma manifest covers thinly: round-trip, differential, crypto test-vector, injection sinks, races, arithmetic conversion, time/expiry and fail-open. It has fixed quotas, a search log, a stdlib-only verifier with a red self-test, and a README for concatenating the rows with the #169 and GO-MAGMA-2 sets. Research and TSV only; nothing was fuzzed or executed.
