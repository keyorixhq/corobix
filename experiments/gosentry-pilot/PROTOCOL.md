# gosentry pilot: rediscovery benchmark protocol

Question: for bugs we already fixed, how long until a native Go fuzz run and a gosentry
(LibAFL) run each find them again from the vulnerable checkout? Criteria below were fixed
BEFORE any measurement. Nothing in this directory has been run as a measurement.

## Candidates

| id | fuzz target | vulnerable parent | role |
|---|---|---|---|
| awssm-empty-secret (#1956) | `FuzzAWSSMConnectorResponse` in `./internal/connect` | `ca0666b0` | informative |
| saml-epilogue (#1889) | `FuzzParseResponse` in `./internal/saml` | `9cb771d6` | informative |
| nat64-ssrf (#1937) | `FuzzIPv4EmbeddingSSRFParity` in `./internal/netutil` | `1d76432f` | sanity tier: any private IPv4 triggers it, native finds it in milliseconds |
| #1936 pagination OFFSET | none | n/a | DROPPED: no bug existed, the fix commit only added a harness |

Full hashes, the validity proof and overlay caveats: `VALIDITY.md`. Targets for #1937 and
#1889 were introduced by their fix commits, so a harness overlay (`overlays/`) is applied to
the vulnerable tree; seeds are the public `f.Add` ones, without the triggering input.

## What is measured

Per run (`rediscover.sh`): seconds from the engine's own first fuzz-progress log line to its
first crash line, execs at that point, crash site and fingerprint hash (sha256 of file:line),
crash-input sha256. Not measured: crash minimisation, race/leak detection (disabled for
gosentry), time spent building (warm run outside the budget). A crash of another class than
the expected one is flagged (`crash_expected_class=false`) and reported, not silently counted.
Both engines: same tree copy, same `-parallel`, same `CPU_PIN`, same wall budget, per-engine
`GOCACHE`, fuzz cache emptied before and after. Native: `-fuzzminimizetime 0s`; gosentry has no
equivalent flag (known asymmetry, minimisation is after the crash line so it does not affect
the measured time).

## Machine state (check with `./check-machine.sh`, it fails on a violation)

- One dedicated server, nothing else running, load average below 0.5.
- CPU governor `performance`, turbo/boost off.
- Same `PARALLEL` and `CPU_PIN` for every run; `taskset` installed when `CPU_PIN` is set.
- Host telemetry: `run-matrix.sh` records every run with `crbx-fz record` (CPU, load, pressure, memory, disk,
  temperature every 5 s) into `telemetry/<cand>__<engine>__s<seed>/` next to the result JSON. Set `CRBX_FZ` to the
  built binary; `MD_HOST_ID` names the price row in `scripts/measurement-day/prices.tsv`. `MATRIX_RECORD=0` turns it
  off; a missing recorder is logged and the matrix still runs. The telemetry is for later tuning, not a criterion.
- Pinned toolchains: stock Go `go1.27.5`; gosentry from `GOSENTRY_GO`, commit
  `d29725910f180cb42f77334122c6158f38777bcf`.
- `setup-worktrees.sh` (needs network) once, then `validate.sh` (all RESULT lines VALID), then
  `run-matrix.sh <budget>` offline and unattended. Order is interleaved (seed, candidate,
  engine) so drift hits both engines alike.

## Calibration on the server before the matrix (not possible on the Mac)

1. gosentry log patterns: run one candidate for 30 s, look at `engine.log`, set
   `GOSENTRY_START_RE` / `GOSENTRY_CRASH_RE` if the defaults miss. Check a run reports
   `engine_start_marker_seen=true` and `crash_expected_class=true`.
2. gosentry seed flag: find how to seed LibAFL; set `GOSENTRY_SEED_ARGS` (`{seed}` is
   substituted). If none exists, the JSON says `seed_applied=false` and the 3 "seeds" are 3
   independent unseeded repeats; say so in the result.
3. Record the chosen values in the result directory.

### Calibration results (server day 2026-12-20, EM-B212X-SSD, gosentry d29725910f)

`calibrated-env.sh` sets the values below. Observed, not assumed:

- **Warm step.** `-fuzztime 1x` is not supported with `-use-libafl`; `rediscover.sh` now skips the warm step for gosentry
  (native keeps it). The Rust runner `golibafl` is rebuilt inside every gosentry run (about 2 min 40 s, first build
  about 3 min 50 s). With the default `GRACE_SECONDS=120` that build alone hits the hard wall limit and the run is
  invalid, so `GRACE_SECONDS=1200` for gosentry. Wall time of a gosentry run is therefore about 160 s longer than its budget.
- **Workers.** `-parallel` does not set the LibAFL client count (log: `clients: 1`). A `-libafl-config` file with
  `"cores": "<CPU_PIN list>"` gives that many clients (8 here), one more core goes to the broker. The wrapper injects it.
- **Start marker.** The default `^fuzz: ` matches nothing for gosentry; use
  `^\[(UserStats|Testcase) #[0-9]+\] run time: ` (`time_basis: engine-log-start`).
- **Seeds.** No seed flag was found: `seed_applied=false`, the 3 "seeds" of a gosentry cell are 3 independent unseeded
  repeats, and gosentry starts from an empty corpus while native starts from the pinned one (`starting_corpus_files` in the JSON). State this next to every comparison.
- **What "found" means for gosentry.** It is LibAFL's `objectives: N >= 1` counter. The run uses `catch_hangs=true`,
  `exec_timeout_ms=1000`, but the objective metadata files of the first matrix all say `"Crash"`, none `"Hang"`. The
  engine log carries no failure text, so `crash_expected_class` stays false for gosentry. The saved objectives live under
  `$GOCACHE/fuzz/<import path>/libafl/tree-*/<Target>/crashes/` (a file per objective plus a `.metadata`; the saml
  target has none, matching its 0/3). After each gosentry run `lib/replay_gosentry.py` replays the objectives of that
  run with the Rust runner (`golibafl run --input <file>`, two attempts each, because one first replay right after a
  rebuild showed nothing and later ones crashed) and checks the replay output against the candidate's `EXPECT_RE`.
  The result JSON gets `crash_expected_class_replay` and a `gosentry_replay` block (sha256, size, relative path, exit
  codes, failure site; no bytes, no messages; the replay output stays in the run directory). `summarize.py` counts a
  find as the expected class when either field is true. A find whose replay does not crash, or crashes elsewhere,
  stays "objective reached, class not confirmed". Replay check on the first matrix (by hand, 2026-12-20): nat64 7 of 7
  and awssm 2 of 2 saved objectives replay into the expected failing check.
- **Load at start.** `loadavg_1m_at_start` is 12 for runs that follow a gosentry run (the previous run's tail), although
  `check-machine.sh` passed at matrix start. Cells are interleaved, so the effect is spread over both engines; it is not
  a quiet-machine start.

## Pre-registered criteria

Let T(c,e) be the median time-to-find over 3 seeds, a not-found run counting as the budget.
Success of the pilot requires ALL of:

- C1: on every informative candidate (2) gosentry T <= 0.5 x native T. NAT64 is excluded from
  the ratio (native time is below timer resolution) but must be found by both engines.
- C2: no candidate is found by native in at least 2 of 3 seeds while gosentry finds it in
  fewer than 2 of 3.
- C3: gosentry finds every candidate in at least 2 of 3 seeds.
- C4: every run is mechanically valid (`invalid_start_seed_failure=false`, JSON written, no
  hard-limit kill). An invalid run is re-run once; a second failure voids the matrix.

Drop gosentry (no further investment) if: gosentry T > native T on both informative
candidates, OR C2 or C3 fails on an informative candidate. Anything in between (e.g. C1 met on
one of two) is "inconclusive": report it as such, no adoption decision on this evidence.

Caveats that bound the claim: 3 informative-plus-sanity candidates, 3 seeds each; AWS is
found by the decoder-mismatch oracle (ledger correction #1967), not by a crash in production
code; SAML/NAT64 depend on harness overlays we wrote. This can show "no better" or "clearly
better on these bugs", not general superiority.

## DECIDED BY ANDREI

- Budget per run (seconds): 600  (decided 2026-12-19; suggested 600; matrix worst case = 18 runs x (budget +
  120 s grace + warm-up); at 600 s about 3.2 h)
- C1 ratio: 0.5  (decided 2026-12-19, as pre-set)
- Seeds: 3  (decided 2026-12-19, as pre-set)
- Approve overlays as faithful stand-ins for the lost original targets: approved (2026-12-19); the
  caveats in the section above stay attached to every result.
- Any change to the criteria after seeing data must be recorded here with the date and a
  reason; do not edit the criteria silently.
