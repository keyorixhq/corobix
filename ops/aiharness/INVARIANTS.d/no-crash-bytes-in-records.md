# No crash input bytes in audit records or reports

Records hold hashes and verdicts. A stage log is stored as a verdict and a sha256,
never as text; only the compile stage keeps its first 40 lines (compiler errors, work
path replaced). `plant` TSVs are read for their `outcome` column only; `check` and
`health` output is parsed for counts and a fixed cause word, and its other fields
(panic text, results) are dropped. A crash is recorded by class and hash.

Guarded by `TestNoCrashBytesInAuditOrReport` (a fake crbx-fz puts a canary where a
crash input would be; red when a stage record keeps its log) and
`TestLeakScannerFires` (the scanner sees a record that does hold it).
Limits: the model's reply and the extracted file are stored as they are; the
throwaway copies, deleted at the end unless `--keep-work`, can hold crash inputs.
