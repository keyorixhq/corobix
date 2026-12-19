### Added

- `crbx-fz health --operators LIST` adds opt-in mutation operators for targets with no comparison or condition: `return-zero`, `return-error` (non-nil sentinel, vet-clean), `stmt-delete` (call statements with unused results; logging, panic and locks kept) and `arith` (`+`/`-` on non-constant integers). The default set and output are unchanged. With `--operators` or an explicit `--callee-depth`, copies are ordered (target, callees by depth, position, operator) before `--max`, and `--json` reports a `selection` object. See `docs/runbooks/health-operators.md`.
