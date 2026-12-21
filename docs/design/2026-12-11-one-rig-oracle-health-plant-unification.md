# One rig for all fuzz projects: plan, and the design for unifying oracle-health and `plant`

Status: proposal, 2026-12-11. Nothing here is built except where marked. Decision owner: Andrei.

## Goal

Maintain one fuzz rig for every project (keyorix, dashdiag, libraries) instead of two overlapping ones. The `Fuzz*` functions and their oracles stay with the code they test. What becomes shared is the rig around them: run record and telemetry, finding records, target description, and the check that an oracle can still see a defect.

## Steps

| Step | What | Risk |
|---|---|---|
| 1 | Shared data schema: run record and telemetry (`manifest`, `host.jsonl`, `events.jsonl`, `results.jsonl`) in `engine/telemetry`, and a thin bash writer for keyorix `fuzz-runner.sh` and oracle-health (ENG-TELEM-2) | low |
| 2 | `crbx-fz` reads the target description keyorix already has (`scripts/fuzzing/targets.conf`, lines `pkg|FuzzFunc|fuzztime`, generated from `targets.d/*.conf`, plus `targets.d/BUDGET.tsv` for priority) as the engine's target model (ENG-RIG-2); nothing in keyorix is rewritten | low |
| 3 | One check for "can the oracle still see a defect": this document | medium, needs a parity gate |
| 4 | `fuzz-runner.sh` becomes a thin wrapper over `crbx-fz run` | high; decided only on data from steps 1 to 3 |

## Step 3: the two mechanisms today

Both answer one question: if this known-bad variant of the code exists, does the harness fail?

| | keyorix oracle-health (bash, `scripts/fuzzing/oracle-health/`) | corobix `crbx-fz plant` (Go, `engine/plant`) | corobix `crbx-fz health` (Go) |
|---|---|---|---|
| Defect source | hand-written patch per entry (`entries.d/ID.conf` + `ID.patch`), 1341 files today | hand-written patch per defect (`defects.tsv` + `patches/ID.patch`) | generated: comparison/condition operators through `go test -overlay` |
| Control | harness on the clean tree must pass | harness on the clean library must pass (`control-ok`) | control run on the unchanged code |
| Run mode | seed corpus replay only, deterministic, no fuzzing time (`HEAVY` entries for the nightly host) | seeds, then fuzz for `--fuzztime` | fuzz for `--time` per copy |
| Failure check | the FAIL must carry the entry's marker text; a marker that the green control already prints is `WRONG-MARKER` | any failure counts (killed-by-seeds / killed-by-fuzz); `harness-error` says nothing | any failure counts |
| Other outcomes | `SKIP` (no Postgres, no superuser), `KNOWN-BLIND`, `--strict` | `survived`, `harness-error` | survivors with `reach` |
| Isolation | throwaway tree copy | copy + `--isolated` | overlay |

## Proposed unified model

A defect record, whatever its source (hand patch or generated):

`id, target, lib|pkg, patch, difficulty, mode (seeds|fuzz), marker (optional), heavy (bool), requires (optional: postgres, ...), family`

One outcome vocabulary for every checker: `killed-by-seeds`, `killed-by-fuzz`, `survived`, `harness-error`, `control-failed`, `wrong-marker`, `skip`, `known-blind`. One result row, written in the shared `results.jsonl` (step 1).

Engine changes, in order:

1. `plant` learns the oracle-health semantics it lacks: `--mode seeds` (replay only), `marker` check with the `WRONG-MARKER` rule, `skip` and `heavy`. No behaviour change for existing runs.
2. A read-only adapter loads keyorix `entries.d` (`.conf` + `.patch`) into defect records. It never writes to keyorix.
3. **Parity gate before anything is replaced:** run `oracle-health.sh` and `crbx-fz plant --mode seeds` on the same entries and compare outcomes row by row. Every difference is classified (bug in the engine, bug in the script, or documented difference). Replacement is considered only when the gate is clean on all non-heavy entries, and the nightly keeps the bash script until the heavy entries have also been compared once.
4. Only then: oracle-health.sh calls the engine; the bash file stays as a fallback for one release.

`health` stays a separate command (generated defects, different question: how many generated variants are caught). Its outcome words and result rows move to the same vocabulary.

## Non-goals

- Rewriting the 1341 entries or the patches.
- Merging `health`-style generated defects with hand-written ones.
- Replacing the bash runner (step 4) before steps 1 to 3 have run in production.
- Changing what a keyorix PR must pass today.

## Risks

- The script has behaviour that is easy to miss in a port: replay generators, entry `DESC`/`PKG`/`TIMEOUT`, `check-patches.sh`, per-dashdiag entries (`dashdiag.d`), `--root` for other Go repos. The parity gate exists to find these.
- Two implementations of the result writer (Go, bash) can drift: one shared test vector (same events through both writers, same lines).
- Plant runs execute harness code: engine mode `--isolated` stays mandatory; the keyorix adapter runs inside the same isolation as today.

## Decisions (Andrei, 2026-12-11)

1. Target description: left to the recommendation. Recommended and adopted: keyorix's own target description stays the source of truth: `targets.d/*.conf` (one `pkg|FuzzFunc|fuzztime` line each, with a comment) generating `targets.conf`, and `BUDGET.tsv` for priority. (Correction: this document first said `fuzz.conf` `[target:<id>]`; that format does not exist in keyorix, it is what the engine's own `gen` writes. Checked against the keyorix repo on 2026-12-11: 459 targets in `targets.conf`, 459 files in `targets.d/`.) The engine reads it (ENG-RIG-2) and builds the `target.yaml` model from it in memory or as a generated file; nobody hand-writes `target.yaml` for keyorix. Revisit only if `targets.d` cannot carry what the module spec needs (oracle proofs, `approved_by`, expected rejections); then extend `targets.d` first, and decide on a file format change separately.
2. dashdiag `dashdiag.d` entries join the shared model after keyorix.
3. The first parity run (oracle-health.sh vs `crbx-fz plant --mode seeds`) may run on pve01, with his explicit "yes" for the run and `GATE=ALLOW`; seeds only, no fuzzing time.

## Check against the telemetry schema built in ENG-TELEM-2 (2026-12-11)

The schema in `docs/design/2026-12-11-run-telemetry-schema.md` (branch `eng-telem-2/record`, written without sight of this document) was compared with step 1 above.

Matches: the four files (`manifest.json`, `host.jsonl`, `events.jsonl`, `results.jsonl`), the `CRBX-EVENT` line for shell drivers, the shared golden vector for the later bash writer, no input bytes and no environment, a version field.

Differences, to reconcile in ENG-RIG-3 (none blocks merging the telemetry PR, because `outcome` is a validated name, not an enum):

| Where | Telemetry schema today | Unified vocabulary above |
|---|---|---|
| `plant-control` outcome | `control-ok`, `control-FAIL:<outcome>` | `control-failed` (the detail goes to an event field) |
| `health-mutant` outcome | `killed`, `survived`, `not-built`, `inconclusive` | `killed-by-fuzz`, `survived`, `harness-error`, ... |
| `health-control` outcome | `ok`, `failed`, `not-built`, `inconclusive` | `control-ok`, `control-failed`, `harness-error` |
| `plant-defect` outcome | `killed-by-seeds`, `killed-by-fuzz`, `survived`, `harness-error` | same (the other four words appear when `plant` learns them) |
| Missing | none of `wrong-marker`, `skip`, `known-blind` exists yet | added with the marker check and the entries.d adapter |

Plan: keep schema 1 as written; when ENG-RIG-3 lands, add a single mapping in the engine (old word to unified word) and bump to schema 2 only if a consumer needs the old words. Until then `record report` reads whatever outcome words are present.

## Converting oracle-health output (ERCONV1)

Now possible: `crbx-fz parity convert --from oracle-health-bash|oracle-health-json --in FILE [--out DIR]` turns oracle-health output into the `id<TAB>word` file `crbx-fz parity` reads. The bash words map as in `engine/outcome`. The `tools/oraclehealth` verdicts map as: `KILLED` -> killed-by-seeds (the gate compares against `plant --mode seeds`), `SURVIVED` and `EQUIVALENT-SUSPECTED` -> survived (a suspicion is not a proof), `TIMEOUT`, `BUILD-FAIL`, `ERROR` -> harness-error. Unknown words, duplicate ids, empty input and a partial last line are errors, never guessed. Invariant: `engine/INVARIANTS.d/parity-convert-explicit-table-no-guess.md`.

Still the owner's: the parity run itself (explicit "yes" and `GATE=ALLOW` on pve01), and one real oracle-health output to confirm the layout the converter assumes (see `docs/runbooks/parity-run.md`).
