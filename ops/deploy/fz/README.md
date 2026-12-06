# fz-orch: the orchestrator side of the fuzz pipeline

Two zones. **fz-orch** (container) holds the credentials (GitHub token, rig ssh key) and never runs
dependency code. **fz-runner** (VM, egress allowlist proxy only) runs the replays and holds no credentials.

- `runner-keeper.conf` — one line per rig: which repo, which GitHub repo, where the runner keeps the
  main and lane trees.
- `crasher-process.conf` — same format as `deploy/mac/crasher-process.conf`, replay host = `fz-runner`.
- `scripts/runner-keeper.sh` (on fz-orch) decides what the runner must have: lane = the commit the rig
  is fuzzing (HEAD of `~/lane/<repo>` on the rig), main = current origin/main. It also checks disk, Go,
  Postgres, the egress path, and trims the Go build cache.
- `scripts/runner-keeper-remote.sh` is shipped to the runner over ssh stdin. The runner downloads the
  public tarball itself from codeload.github.com, pre-fetches modules, then swaps the tree under an
  exclusive lock. Replays hold that lock shared, so a swap never happens under a running test.

Use with crasher-process: `CPR_CONF=deploy/fz/crasher-process.conf CPR_KEEPER=scripts/runner-keeper.sh`.
With `CPR_KEEPER` unset nothing changes (the Mac path with git on the replay host).

Egress allowlist on the runner proxy (pve01, `/etc/tinyproxy/fz-runner.allow`): proxy.golang.org,
sum.golang.org, storage.googleapis.com (module zips), github.com, codeload.github.com,
objects/raw.githubusercontent.com, deb.debian.org + security.debian.org (Postgres, can be dropped once installed).
