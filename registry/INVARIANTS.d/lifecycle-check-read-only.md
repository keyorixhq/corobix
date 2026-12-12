# lifecycle-check, pipeline coverage and alert-volume only read

`fz.py lifecycle-check`, `fz_pipecov.py`, `fz_attention.py` and `ops/alert-volume.py` never write a record, a
job result file or any input they read, and never run anything a record names. Output names record ids and
function names, never crash bytes (the base64 column of `cand.tsv` is not read).
The only writers in this feature are `fz_alerts.py` (its own dedupe state file and decision log, only when a
caller passes them) and the notify paths that call it.

Guarded by `tests/test_lifecycle.py::Cli.test_read_only_and_lists_violations` (save() raises, file bytes and mtime
unchanged) and `tests/test_pipecov.py::Blindness.test_cli_exit_code_and_no_bytes_column_is_printed`.
Limits: the first guard watches the record file and its directory listing, not other paths; `fz_alerts` fails
open (a broken state file means the alert is sent), by design.
