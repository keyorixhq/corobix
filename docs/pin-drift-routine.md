# Pin drift routine (monthly)

Two kinds of pin live in `targets/libs/go.mod` and `targets/libs-extra/go.mod`:

- **Shared pins**: modules keyorix main also requires (for example `golang.org/x/crypto`).
  They must match keyorix main exactly. `scripts/check-shared-pins.sh` enforces this.
- **Library-under-test pins**: the libraries the targets fuzz (JWT, PKCS#7, SAML, WebAuthn, ...).
  A newer version can change what an existing input does, so these are bumped only after a replay.

## 1. Report

    scripts/pin-report.sh

Prints `CURRENT` / `NEWER` per direct dependency of both modules, then the guard verdict
(`GUARD OK` or `GUARD FAIL` with the modules). Exit 0 = nothing to do, 1 = newer versions or guard
drift, 2 = a step could not run (`ERROR` line: no network, proxy down, unreadable go.mod). An exit 2
is not a pass; fix the cause and re-run.

## 2. Shared pins

Move them to the keyorix main version: `scripts/sync-shared-pins.sh --apply` (verifies with tidy, vet and
the seed tests, and rolls back on failure). The guard must then be green. Do not add an allowlist row to
make it green; a row is only for a divergence with a written reason and a review date.

## 3. Library-under-test pins

For each `NEWER` line:

1. Read the upstream changelog or the source diff between the two versions.
2. Bump on a scratch branch (`go get <module>@<version>`, `go mod tidy`).
3. Replay in replay mode only (`go test -run '^FuzzX$'`, at most 60 s per target, no mutation campaign)
   every committed regression input and every kept input from the private registry, before and after.
4. If every result is unchanged, the bump goes into the PR. If any input starts or stops failing,
   the bump is NOT in the PR: record it in the private report and tell the coordinator.
   Public text never describes the cause.

## 4. After the merge

Redeploy the rig that fuzzes the bumped module (`deploy/deploy.sh libs`, `deploy/deploy.sh libs-extra`).
This needs the owner's approval; a PR never deploys.

## Suggested schedule

`scripts/pin-report.sh` is read-only and needs only a Go toolchain and network, so a scheduled job can run it
on the first of the month and open an issue when the exit code is non-zero. The existing
`scripts/weekly-pin-sync.sh` already covers step 2 on its own schedule.
