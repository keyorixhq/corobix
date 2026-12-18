# Measurement day on one dedicated server

Prepared 2026-12-18. Scripts: `scripts/measurement-day/`. Server: Scaleway Elastic Metal **EM-I120E-NVMe** (EPYC 8024P, 8 cores / 16 threads, 64 GB DDR5), hourly billing, about 0.36 EUR per hour at the time of writing (verify at order). Console balance on 2026-12-18: 76.70 EUR.

**Rules that apply to the whole day**

- The server is ordered and deleted only on the owner's words. Ordering needs: "order", region (Paris or Amsterdam), and the time the server may live. When the work is done, ask "done, delete?" and wait.
- Nothing from the owner's accounts goes on the server: no API keys, no ssh agent forwarding, no Git credentials. Code arrives as bundles or tarballs pushed from outside. Generated (AI-written) harness code is untrusted; this server, with no secrets and deleted afterwards, is its isolated runner.
- Registry rule: no crash bytes in notes, reports or the result pack (`90-collect.sh` drops lines that name saved inputs).
- Every number from this day is reported with the hardware (`machine.txt`), the governor and boost state, and as executions, not only seconds.

## What the day is for

| # | Measurement | Script | Needs before the day |
|---|---|---|---|
| 1 | Calibration set (microbenchmarks, optional fixed fuzz targets) here and on pve01 | `01-calibrate.sh` | `CAL_TARGETS` file (fixed targets such as B07) if wanted; pve01 part needs "yes" + `GATE=ALLOW` |
| 2 | ENG-3: `health --jobs` on 2, 4, 8 real cores, 3 reps, same verdicts at every jobs value | `10-eng3-scaling.sh` | built `crbx-fz`, a keyorix checkout at a pinned commit, one target id |
| 3 | ENG-1V: `health --callees` end to end on h02, h04, h08, h15, h19; and the re-measure of the AI-HARNESS-3/4 health numbers after the ENG-CLEAN fix | `30-health.sh` | list files `TARGET<TAB>SRC<TAB>HARNESS_DIR<TAB>FUZZ_FUNC` (harness branches; the AI-harness ones are on pve01, not on GitHub) |
| 4 | Timing-leak measurement (K12 follow-up) with null and positive controls | `40-timing.sh` | the tool from SESSION TIMING-MEASURE-1 and its command from `docs/fuzzing/timing-measurement.md` |
| 5 | PD2 resume to 20 clean worker-hours | `20-pd2.sh` | pd2 commit `41089b6d0` (git bundle from pve01 `/mnt/data/wave6/pd2-repo`), the cached corpus (3,294 entries) copied from pve01 CT 270 |
| 6 | Calibration again at the end (drift check) | `01-calibrate.sh ref-end` | |

Not scripted on purpose: replication of AIH-RECALL run 4 and AIH-E4 on the reference machine. Decide that after their pre-registered results are in; it is the one rerun that gives the headline numbers a reference-machine twin.

## Order and time budget (about 8 hours, about 3 EUR)

| Step | What | Time |
|---|---|---|
| 0 | `00-bootstrap.sh` (root): apt, Go 1.27.3, user `mdrun`, Postgres with 4 databases | 0.5 h |
| 1 | `02-quiet.sh` (root): governor performance, boost off, timers stopped; then `01-calibrate.sh ref-start` | 0.3 h |
| 2 | Timing (`40-timing.sh`) first, in the quiet window, before anything loads the machine | 1 to 2 h |
| 3 | ENG-3 (`10-eng3-scaling.sh`) | about 1 h |
| 4 | ENG-1V and health re-measure (`30-health.sh`) | about 1 h |
| 5 | PD2 (`20-pd2.sh`, 3 lanes of 2 cores, 7-minute chunks, `HOURS=2.5`) | 2.5 h |
| 6 | `01-calibrate.sh ref-end`, then `90-collect.sh`; pull the pack and verify the sha256 | 0.3 h |

If a step needs the tool that is not ready (timing), skip it; it is the only step that can be moved to a second, shorter day.

## PD2 deviation (state it in the report)

The first campaign ran one lane of 2 workers on pve01 (4.40 clean worker-hours in campaign 2, 5.42 cumulative, 27.1 % of 20 h). Here three independent lanes run at once, each with its own copy of the corpus and its own database, so the corpora diverge. Clean worker-hours add up (3 lanes x 2 workers x wall hours: 2.5 h gives 15 worker-hours, enough for the remaining 14.6). Say that the evidence is three lanes, not one long lane. 60-second chunks are not used: they never leave the baseline phase.

## Why these choices

- Real cores, never SMT siblings: `physical_cpus` picks one thread per core, so "8 cores" means 8.
- Fixed frequency: boost off, governor performance; the state is written to `machine.txt` and repeated at the end.
- The same calibration script runs on pve01. Old pve01 numbers are then compared through execution counts and the calibration ratio, not by re-running everything.

## Orders of the owner, in the order they are needed

1. "Order", region, time. (An order the assistant does not make on its own.)
2. The files for steps 3 and 5 are moved by the assistant: bundle from pve01 (read-only `git bundle`, no run) and the corpus cache, then `scp` to the server.
3. After the pack is pulled and verified: the assistant asks "done, delete?" and waits.

## Not verified when written

- Exact EM-I120E price and availability in the chosen region.
- The `jq` filter in `10-eng3-scaling.sh` (uses `.results[]` fields `verdict`, `class`, `reach`, `survivor_class` and the counts from `health/health.go`); check on the first run and fix there if the report shape changed.
- `40-timing.sh` is a wrapper; its command comes from the TIMING-MEASURE-1 runbook once that session is merged.
- Nothing here was run: no server, no pve01 run, no script on a real machine. Only `bash -n` and shellcheck were run.

## Host telemetry and chunk length (added after the first day)

- Every step script calls `md_record_self` right after sourcing `env.sh`: the step re-executes under `crbx-fz record`, which samples the host every 5 s (CPU busy, load, pressure, memory, disk, temperature) into `$MD_RES/telemetry/<step>-<time>/` (`manifest.json`, `host.jsonl`). Off with `MD_RECORD=0`; set `MD_PRICE_PER_HOUR` (EUR) to get the cost in the report. The first day did NOT record host data for ENG-3, ENG-1V and the calibration (only `time -v` and the health metrics); PD2 got a separate recorder started by hand.
- PD2 chunks: every `go test -fuzz` run replays the cached corpus first. With 4773 entries that took about 6.5 minutes, so 7-minute chunks fuzzed for about 35 seconds each. The script now defaults to one chunk that fills the run. Count only the time after the baseline as fuzzing time in any report.
