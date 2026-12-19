#!/usr/bin/env bash
# Local pre-PR gate for corobix. Hosted CI is intentionally disabled for this
# repo (the .github/workflows/ci.yml workflow was removed) — run this before every
# PR. Mirrors what CI ran (shellcheck + bats) and adds go vet + govulncheck on the
# target modules.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== shellcheck =="
shellcheck fuzz-runner.sh harvest-crashers.sh crasher-pull.sh crasher-watch.sh crasher-process.sh crasher-health.sh scripts/crasher-replay.sh scripts/require-deadline.sh scripts/sync-stall.sh scripts/check-shared-pins.sh crossversion/replay-diff.sh scripts/triage-crasher.sh

echo "== stall.go copies in sync =="
scripts/sync-stall.sh --check

echo "== bats =="
bats tests/

echo "== go vet (target modules) =="
for m in targets/*/; do
	[ -f "${m}go.mod" ] || continue
	echo "  ${m}"
	( cd "$m" && go vet ./... )
done

echo "== cgo oracles (cgo/): vet + test =="
( cd cgo && go vet ./... && go test ./... )
echo "== engine (engine/): vet + test =="
( cd engine && go vet ./... && go test ./... )
echo "== fuzz-sched (tools/fuzz-sched/): vet + test =="
( cd tools/fuzz-sched && go vet ./... && go test ./... )


# Version matches keyorix's own ci.yml pin (golang.org/x/vuln/cmd/govulncheck@v1.8.0) --
# not enforced here, just kept in sync by convention so a finding means the same thing
# in both places. Not auto-installed (same as shellcheck/bats above): install once with
# `go install golang.org/x/vuln/cmd/govulncheck@v1.8.0`.
echo "== govulncheck (target modules) =="
for m in targets/*/; do
	[ -f "${m}go.mod" ] || continue
	echo "  ${m}"
	( cd "$m" && govulncheck ./... )
done

echo "== require-deadline lint (per-input deadline on every target) =="
scripts/require-deadline.sh

echo "== shared-module pin drift (targets/*/go.mod vs keyorix main) =="
scripts/check-shared-pins.sh

echo "OK - all local checks passed"
