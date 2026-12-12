# Starved replay mode and path to a deterministic test (draft, 2026-12-10)

Status: draft for review (2026-12-10). Implemented 2026-12-12: `ops/starve-replay` (Go; sections 2 and the budget line, serial rule, gate, caps, seconds per run; section 3 is a README checklist only). NOT implemented: the target list of section 4 as a job, the night timer, the open points of section 5 (none verified), any real run. Inputs are named by record id and hash, never by bytes.

## 1. Why

`FuzzMySQLResponseMixing` failed only under CPU starvation: 24 copies at `nice 19`, `-test.cpu 1`, count 150 gave failures in 8 of 24 processes (about 18 in 7,200 runs, 0.25%); about 2,300 unstarved runs gave none. The rig never found it because it replays on an idle machine. Timing-dependent bugs in network-protocol code are exactly what hostile-server fuzzing should find, and the current process finds them by accident.

## 2. The mode

`ops/starve-replay.sh <package> <function> [input...]`:

1. build the test binary once (`go test -c`);
2. run P copies (P about 2x logical CPUs) at `nice 19`, each with `-test.cpu 1`, `-test.run` for the function (or one input), `-test.count K`;
3. collect per copy: exit code, failing run count, the failure line; write the structure of the reproduction contract (mode `starved`, runs, fails, commit, machine).

Stateful backends (Postgres) run one copy at a time, because parallel copies share one database; they are therefore only partly covered. This is a limit to state in every verdict.

Budget: the default matrix needs at least 300 runs per function (contract section 4). A run's duration was not measured here; the first use should record seconds per run, so the cost per function becomes a number instead of a guess.

## 3. From load-dependent to deterministic

A load-dependent failure is a lead, not yet a finding. The path, as in `FIX-MYSQL-MIXING-1`:

1. starved mode finds the failure and a failing input;
2. read the failure line to name which two actors race (here: the reader of reply A and the check before query B);
3. replace the scheduler by an explicit hand-over: a test server that writes the reply in two parts with a pause the test controls (a channel), so the bad interleaving happens every time;
4. show 50 of 50 failures with the hand-over and 0 of 50 when the reply is written at once;
5. keep a regression test that passes while the behaviour exists and fails with a message to delete the exemption when it stops (the pattern of `TestMoreToComeHeartbeatFloodStillReproduces`);
6. classify: capability gained by a hostile server (usually none, because it already controls all bytes), driver defect, hardening, or by design.

## 4. Which functions get it

Functions tagged as network protocol, handshake, reply parsing, or anything with goroutines, deadlines, or connection reuse. A first list comes from the harness tags; proposal: pgx, mysql, mongodb, redis drivers and the HTTP-like clients already in the corpus.

## 5. Open points (not verified)

- Whether `nice` on macOS and on the Linux runner starve in the same way; on Linux a cgroup `cpu.max` quota would be more reproducible. Not tested; the MySQL result is from one Mac only.
- Whether the same mode finds the bug on arm64 and amd64 alike.
- Whether `-test.cpu 1` is the dominant factor or the process count; a small experiment (vary one factor at a time, 7,200 runs each is too much, use 1,000) would tell.

## 6. Decisions needed

1. Run it on the Mac (shared, perturbs other work) or on the runner under the pve01 gate. Proposal: runner, gate-checked, as a night job; the Mac only for one-off investigations.
2. The target list of section 4.

## 7. Decisions taken (2026-12-12, by proposal; owner may override)

Andrei approved building this design on 2026-12-12; nobody answered the decisions, so the proposals stand:

1. Runner under the pve01 gate, as a night job; the Mac only for one-off investigations. (`--gate-cmd` implements the gate check; the night job itself is not built.)
2. Target list of section 4: pgx, mysql, mongodb, redis drivers and the HTTP-like clients already in the corpus. (Not wired: the tool takes one function at a time.)
