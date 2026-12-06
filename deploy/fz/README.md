# Orchestrator / runner zones

Two zones. The **orchestrator** holds credentials (GitHub token, rig ssh key) and never runs dependency code.
The **runner** (egress allowlist proxy only) runs the replays and holds no credentials.

- `scripts/runner-keeper.sh` (orchestrator) decides what the runner must have: lane = the commit the rig is fuzzing,
  main = current origin/main. It also checks disk, Go, Postgres, the egress path, and trims the Go build cache.
- `scripts/runner-keeper-remote.sh` is shipped to the runner over ssh stdin: the runner downloads the public tarball
  itself, pre-fetches modules, then swaps the tree under an exclusive lock (replays hold it shared).
- Host-specific configs are not in this repository. Start from the `*.conf.example` / `*.example` files here and keep
  your copies in a private repo: `RK_CONF` (runner-keeper), `CPR_CONF` (crasher-process), `CP_HOSTS_FILE` and
  `CP_THIRD_PARTY_FILE` (crasher-pull). With `CPR_KEEPER` set, crasher-process asks the keeper to prepare the runner;
  unset, nothing changes (the git-on-the-replay-host path).
- The runner's proxy is taken from `RK_PROXY` or from `/etc/profile.d/fz-egress.sh` on the runner.
