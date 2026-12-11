# A fix is `verified-fix` only if the reproducer failed before and everything passes after; no crash bytes in records

The model is not called unless the reproducer fails three times on a pristine copy (`not-reproduced`, `flaky`, `error`
stop earlier). `verified-fix` needs, on the patched copy: the reproducer subtest ran and passed, every corpus file
passes, `go test ./...` passes, `go vet` is clean, and no guard flag. A flagged patch is `suspicious`, listed for a
human. The reproducer is named by file name and sha256; its values are removed from the failure message in the prompt;
go logs are stored as hashes.

Guarded by `TestScenarios` (correct fix, deleted check, special-cased reproducer, test-file patch, garbage, a fix that
breaks `TestRecordsBasic`, recover), `TestNotReproducedStopsBeforeModel`, `TestFlakyStopsBeforeModel`,
`TestSuspicionTable`, `TestNoReproducerBytesAnywhere` with `TestRedactionScannerFires` (the harness message quotes the
input; the prompt, records, report and patch file hold none of it).
Limits: see "What it does NOT verify" in the README (heuristic guards, redaction covers raw and Go-quoted forms only).
