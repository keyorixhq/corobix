### Changed

- `crbx-fz quick` now replays the saved input of a timeout or out-of-memory failure `--confirm-runs` times (default 5, 3 to 20) in a quiet process before it counts as a finding. A failure that does not fail every replay with the same class and top frame is reported in its own `resource-flaky` section with the counts (`confirmed 2/5`), and is not counted as a finding, not in SARIF or `--findings` records, and does not change the exit code. Timeouts get one extra replay at 5 times the call limit (`hang` or `slow`). Other classes are unchanged byte for byte. See `engine/README.md`.
