### Added

- Offline plateau-breaker tooling in `experiments/plateau-seeds/`: `uncovered` lists the uncovered blocks of a Go coverage profile with their guarding conditions, `prompt` renders a deterministic seed-request prompt per fuzz target, `intake` validates and quarantines model-written seed candidates as untrusted data, and `keep` keeps only seeds that add coverage (isolated runner only). Includes a pre-registration for a 3-target, 3-arm experiment; no model is called and nothing runs in the per-exec loop.
