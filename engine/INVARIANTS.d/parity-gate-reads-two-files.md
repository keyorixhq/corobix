# `crbx-fz parity` reads two result files and runs nothing

The parity gate (`engine/parity`) opens `results.tsv` of the bash side, `results.tsv` of `plant`, and an optional allowlist, as text. It runs no command, applies no patch, and a diagnostic names a file and a line, never text of a result line. An unknown outcome word, a duplicate id or an allowlist row without a reason is exit 2; a difference not on the allowlist, or an allowlist row that covers no difference, is exit 1.

Guarded by `parity.TestAllowlistCoversOnlyWhatItNames`, `TestStaleAllowRowFails`, `TestAllFourCases` (each watched red by mutating `Compare`), `TestBadInputs`, `cmd/crbx-fz.TestParityExitCodes`.
Limits: it trusts what the two files say (see `docs/runbooks/parity-run.md`).
