# The plant harness runs with an allow-list environment

`plant` starts every go subprocess (the harness is untrusted code) with only PATH, HOME (an empty directory
under `--out`), GOCACHE, GOMODCACHE, GOFLAGS, GOTOOLCHAIN, GOMAXPROCS, GOWORK, GOPROXY, PWD, LANG and TMPDIR.
Nothing else of the caller's environment is inherited. Each run starts from an empty fuzz cache unless
`--carry-cache`. Seed-kill classification looks only at the go tool's own `[build failed]`/`[setup failed]`
summary lines, never at message text.

Guarded by `plant.TestHarnessEnvironmentIsScrubbed` (compares names only), `TestFuzzCacheIsCleanPerRun`,
`TestSeedOutcome`. Limits: the allow-list does not isolate the network or the file system; use `--isolated` zones.
