# starve-replay: starved replay mode (STARVE-1)

Implements section 2 of `docs/design/2026-12-10-starved-replay-mode.md` for the "starved" mode of the reproduction
contract (`docs/design/2026-12-10-reproduction-contract.md`, section 3). Go, standard library only; builds with
`go build ./ops/starve-replay` from its own module (`go.mod` here).

    starve-replay --pkg DIR --func FuzzX [--input SUBTEST [--input-file FILE]] [--failure-class LABEL]
        [--p N] [--count K] [--target-runs 300] [--nice 19] [--serial]
        [--serial-patterns pgx,postgres,mongo] [--serial-markers KEYORIX_TEST_PG_DSN,CR_PG_DSN]
        [--gate-cmd 'CMD'] [--max-wall 1h] [--bound-target 0.01] [--out record.json]

What it does: `go test -c` once; then P copies (default 2 x logical CPUs) of `nice -n 19 pkg.test -test.cpu=1
-test.run '^Fn$' (or '^Fn$/^input$') -test.count=K -test.v`; per copy it keeps exit code, runs, failing runs, wall
seconds and redacted failure lines; one JSON record on stdout (or `--out`, never overwritten).
K defaults to ceil(target-runs / P). Exit: 0 record written, 1 error, 2 usage/cap refused, 3 gate denied (no record),
4 record written but incomplete (a copy was vacuous, not started or killed by the wall cap).

## Record
`schema, function, package, failure_class, input{name,sha256,sha256_of}, mode:"starved", runs, fails, commit, date,
arch, machine{os,arch,cores,go_version}, params, wall_s, seconds_per_run_copy_mean, seconds_per_run_throughput,
bound, derived, incomplete, copies[]`. `engine/repro` is not on main yet, so the field names follow contract section 3
(runs, fails, tree commit, date, machine/arch) and the telemetry schema's conventions (UTC ms time stamps, no host
name); when `engine/repro` lands, align names (listed in LEFTOVERS of the report). No verdict is typed: `derived` says
"not reproduced in starved (n runs, bound b)" or "failed in starved: k of n; load-dependent vs transient needs a
cold-input record".

- Cost: `seconds_per_run_throughput` = total wall / total runs, the basis for the 300-run budget of a function
  (multiply by 300); `seconds_per_run_copy_mean` is per-copy wall / runs and is inflated by contention.
- Bound: `bound.line` says whether 3/n reached `--bound-target` (1%), e.g. 300 clean runs: 1.000% reached; 299: not.
  With failures there is no bound line claim. If runs < `--target-runs` the line says so.
- Redaction: a failure line is `kind, site (file.go:N), test name, msg_sha256` (12 hex). The message text itself is
  never stored. A hash of a short message can be brute-forced; do not treat it as secret for tiny inputs. Input is
  referred to by name and sha256 (of `--input-file` when given, else of the name). Names must be short plain names.
- Serial: a package path containing a serial pattern (default pgx, postgres, mongo; `--serial-patterns ''` disables),
  a `.go` file mentioning a marker (default the two Postgres DSN variables of `fz-unverified-orch.sh`), or `--serial`
  runs copies one after another (default P=4 then). Observed concurrency is in `params.max_concurrent_observed`.
- Caps (refused, not clamped): P <= 64, count <= 1000, max-wall <= 4h, nice 0..19.
- Gate: `--gate-cmd` is run with `sh -c` (60 s limit) before the build and before each copy. Only exit 0 with last
  stdout line `GATE=ALLOW` allows; anything else is deny (exit 3). No bypass flag. The tool does not know what the
  pve01 gate command is; pass it.

## Worked checklist: from load-dependent to deterministic (documentation only, not implemented)
Design section 3, as steps for a person; nothing here is automated.
1. Starved record shows fails > 0: keep the record id and input name/hash; do not paste input bytes.
2. Read the failure site (`file.go:N`) in the source; name the two actors that race.
3. Write a test server with an explicit hand-over (a channel the test controls) so the bad interleaving happens every time.
4. Show 50 of 50 failures with the hand-over and 0 of 50 when the reply is written at once.
5. Keep a regression test that passes while the behaviour exists and fails with "delete the exemption" when it stops.
6. Classify: capability gained by a hostile server, driver defect, hardening, or by design.

## Open points of design section 5: NOT verified
- `nice` on macOS vs the Linux runner; cgroup `cpu.max` as a more reproducible alternative. Not tested here.
- arm64 vs amd64. Not tested (fixture tests ran on linux/amd64 only).
- Whether `-test.cpu 1` or the process count dominates; no experiment run. The tool varies neither separately.

## Limits
- Postgres-backed (and other stateful) targets are only partly covered: serial copies cannot show interference between
  processes, only slow-down of one process; the record says so under `params.limits`.
- The tool was only run against tiny fixtures (always-pass, deterministic fail count, panic). No real harness, no
  starved race, no timing claim has been measured; the cost per function is a number only after a first real use.
- `-test.count K` runs repeat inside one process (state carries over between runs); fresh-process runs need larger P.
- A copy killed by the wall cap counts the runs seen so far; runs in flight are not counted as failures.
- A panic or `os.Exit` ends a copy: it counts one failure and the remaining runs of that copy never happen, so
  `runs` is lower than P x K.
- `go test -c` output is dropped (it can quote source); a build failure only says so.
