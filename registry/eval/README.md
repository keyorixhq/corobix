# Triage ground-truth set: schema and tools

The ruler for AI first-pass triage (`fz_ai_triage.py`, `AI-TRIAGE-EVAL-1`) and later for AI harnesses. Design:
`docs/design/2026-12-10-triage-ground-truth-set.md`. This directory holds the **machinery**; the 65 reviewed records and
their labels are **not** here.

## Layout (proposal, decision 1)

| file | where | what |
|---|---|---|
| `triage_gt.py` | this repo | case format, validator, split, frozen ledger (`validate`, `split`, `assign` commands) |
| `triage_score.py` | this repo | the scorer |
| `testdata/*SYNTHETIC*` | this repo | 12 invented cases (ids `SYN-*`, `"synthetic": true`) and matching predictions |
| `registry/eval/triage-gt-v1.jsonl` | **data repo (fuzz-corpus)** | the real cases, labels as of version 1 |
| `registry/eval/triage-gt-v1.frozen-ledger.jsonl` | data repo, committed | one line per prompt version that scored the frozen part |

Predictions are produced by the system under test from `triage_gt.model_input(case)` only (id, input hash, snapshot).

## Case format (JSON lines, schema `triage-gt/1`)

```
{"schema":"triage-gt/1", "id":"<record id>", "input_hash":"sha256:<64 hex>", "snapshot_sha256":"sha256:<64 hex>",
 "snapshot":{"created":"YYYY-MM-DD", "commit":"...", "function":"FuzzX", "oracle":"...",
             "budget":{"name":number,...}, "log_excerpt":"<scrubbed, <= 4000 chars>"},
 "labels":{"verdict":"real|false-positive|handled-elsewhere|not-reportable", "cause":"O-SPEC|O-GAP|O-SYS|B-CAL|H-GEN|R-ENV|P-OK|FIX|UNK",
           "label_date":"YYYY-MM-DD", "label_source":"human-review|replay|fix-commit", "weak":false,
           "label_version":1, "change_reason":"(required when label_version > 1)"},
 "synthetic": true   (only for the fixture; id then starts with SYN-) }
```

`verdict` may be null only for cause `UNK`. `snapshot_sha256` is the sha256 of the canonical JSON of `snapshot`.
Crash input bytes never appear: an input is named by its hash. The validator (`python3 triage_gt.py validate FILE
[--no-synthetic]`) rejects unknown keys, any snapshot field that only exists after creation (final disposition, cause
code, review text, ...), and label dates before creation. Use `--no-synthetic` on the real file.

Prediction lines: `{"id":..., "verdict": <4 labels or "needs-human">, "cause": <cause code, optional>, "cost": <number, optional>}`.
`needs-human` is the system declining to decide; it is never a lost finding.

## Split

`split_of(id)` = sha256 of the id, bucket < 3077 of 10000 is `frozen` (about 20 of 65), the rest `dev` (about 45). It never
changes when cases are added. `python3 triage_gt.py split FILE` prints counts per cause and flags a cause with no case in a
part (stratification is by expectation, not by construction: a hash of the id cannot guarantee it).

## Scoring

```
python3 triage_score.py --cases triage-gt-v1.jsonl --preds preds.jsonl --prompt-version v7 --part dev
python3 triage_score.py ... --part frozen --ledger triage-gt-v1.frozen-ledger.jsonl   # once per prompt version
```

Printed, in this order: lost-finding rate with the number of positives and the ids; noise removed; 4-way agreement;
per-cause recognition and the causes never named; the two baselines (majority label per target function, learned on the
dev part, leave-one-out, ties resolved real first; always-send-to-human); cost per case; UNK cases apart; weak labels as
their own block. Every rate is k/n with an exact 95% interval. While positives < 20 the scorer prints: *the lost-finding
metric is a report, not a gate, until at least 20 positives exist* (decision 3, by proposal). A real case predicted
`not-reportable` is listed next to the lost ids but is outside the fixed metric.

## How a label change becomes a new version

Labels are never edited in place. A change (a replay under the reproduction contract confirms or flips a weak label, a
review is overruled) is written as a new file `triage-gt-v2.jsonl`: the changed cases carry `label_version` 2 and a
non-empty `change_reason`; unchanged cases are copied verbatim. A new file has its own ledger. Scores of different set
versions are not compared without saying so. The snapshot of a case never changes.

## Known weaknesses of the set (from the design)

- Positives are thin: the review labelled mostly false positives and handled records; true active findings are not
  hand-verified to the same depth. Plan: add the E4 planted-defect cases and FIX-class records. Until then lost-finding has
  few positives and low power; its count is printed next to it.
- One reviewer, one day: labels are two people's judgement, not independent.
- About 65 cases: wide error bars; read the counts and intervals, not only the percentages.

## What these checks do not verify

- Leak scan is by key name and by cause-code/verdict words; a paraphrase of the review inside `log_excerpt` passes.
  Whether a snapshot really is "as of creation" is a property of how the data repo builds it, not checked here.
- The ledger is a file: someone who deletes or rewrites it can score twice; it is protected by being committed in the
  data repo (history shows it), not by the tool. It also cannot stop tuning on dev-part labels indirectly.
- The scorer trusts the case file's labels; a wrong label is not detected. Hand-computed golden numbers cover the
  fixture only, not real-set behaviour (ties, tiny cells).
- Stratification is by expectation; the baselines are simple references, not the best possible rule.
