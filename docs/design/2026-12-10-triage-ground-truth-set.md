# Ground-truth set for AI triage and AI harness evaluation (draft, 2026-12-10)

Status: approved to build 2026-12-12. Implemented (TGT-1, registry/eval/): case format and validator, deterministic split, frozen-part ledger, scorer with fixed metrics and exact intervals, synthetic fixture, README. Not implemented: the 65 labelled records and `triage-gt-v1.jsonl` (data repo), the E4 positives, section 6 (AI harnesses), the re-check of weak labels under the reproduction contract. Originally: draft for review (2026-12-10). Inputs are named by record id and hash, never by bytes.

## 1. Why

Two AI-guided steps need the same ruler: AI first-pass triage (`fz_ai_triage.py`, being evaluated by `AI-TRIAGE-EVAL-1`) and AI-generated harnesses (`AI-HARNESS-1`). Today the only labelled data is the 65-record review (docs/triage/2026-12-10-false-positives-review.md). If each experiment builds its own labels, results cannot be compared and prompts get tuned on the labels they are then scored on.

## 2. Contents

Source of labels: the 65 reviewed records. Counts by cause code: O-SPEC 9, O-GAP 8, O-SYS 7, B-CAL 7, H-GEN 7, R-ENV 4, P-OK 3, FIX 5, UNK 15. Of the 43 false positives, 36 trace to our own oracles, budgets or harnesses.

Each case stores: record id, input hash, the information that existed when the record was created (log excerpt, function, oracle name, budget numbers, commit), and the labels: 4-way verdict (real, false-positive, handled-elsewhere, not-reportable), cause code, label date, label source (human review, replay, fix commit).

Layout (proposal): `registry/eval/triage-gt-v1.jsonl` plus `registry/eval/README.md`; labels are versioned, a changed label is a new version with a reason.

## 3. Rules that keep it honest

- **Snapshot as of creation.** The model input is built from what existed at record creation. Fields such as final disposition, cause code and review text are never in the input.
- **Dev and frozen test split.** About 45 cases for prompt work, about 20 frozen and untouched until a version is declared; stratified by cause code. The test part is scored once per prompt version.
- **UNK (15 cases) are not scored as errors.** They are reported separately: "needs a human" is the correct answer for them. Scoring them as right or wrong would reward a guess.
- **Labels expire with the contract.** A "false-positive" label resting on a warm replay only is re-checked under the reproduction contract; until then it is marked weak. Weak labels are scored separately.

## 4. Metrics (fixed in advance)

1. **Lost-finding rate (primary):** truly active cases labelled false-positive or handled by the system. Target: zero on the frozen test part; any case is shown by id.
2. **Noise removed:** share of the known false positives the system labels false-positive, with the lost-finding rate next to it (never one without the other).
3. 4-way agreement and per-cause recognition (which cause codes it can name, which never).
4. Reference baseline: group by target function and copy the majority label; and "always send to human". A result is reported only relative to both.
5. Cost per case.

## 5. Known weaknesses of the set

- Positives are thin: the review labelled mostly false positives and handled records. True active findings are not hand-verified to the same depth. Plan: add the planted-defect cases from E4 (known real defects, pkcs7 patches) and the FIX-class records as positives; until E4 runs, the lost-finding metric has few positive cases and its power is low. State the number of positives next to the metric.
- One reviewer, one day. Labels are Andrei's and my judgement, not independent.
- 65 cases give wide error bars; report counts, not only percentages.

## 6. Reuse for AI harnesses

Same set of rules, different cases: hard signatures from `AI-HARNESS-1` plus planted defects (recall-benchmark style). Metric: share of generated harnesses that build, pass `health`, and catch the planted defect; baseline: no-AI templated harness where one exists.

## 7. Decisions needed

1. Location of the set (registry/eval/ in fuzz-corpus is the proposal).
2. Split sizes (45/20) and whether the frozen part may ever be reused after a prompt version is published.
3. Whether to wait for E4 positives before using lost-finding as a gate (proposal: report it, do not gate until at least 20 positives).

## 8. Decisions taken (2026-12-12, by proposal; owner may override)

Andrei approved building this design on 2026-12-12. No decision was recorded for section 7, so the proposals were taken:

1. Location: the set lives in the data repo (`registry/eval/triage-gt-v1.jsonl` in fuzz-corpus); schema, validator, split, ledger and scorer live here in `registry/eval/`. Needed in the data repo (not done here): the case file and `triage-gt-v1.frozen-ledger.jsonl`.
2. Split: about 45 dev / about 20 frozen, a hash of the record id (bucket < 3077 of 10000). Reuse of the frozen part: it is scored once per prompt version (ledger); a version that has scored it is recorded and cannot score it again; after a prompt version is published the frozen part counts as seen for that version, and new claims need a new prompt version. A fresh frozen part would need a new set version (file) with its own ledger.
3. Lost-finding is a report, not a gate, until at least 20 positives exist; the scorer prints that sentence while positives < 20.

Interpretation choices made while building (also overridable): a real case predicted `not-reportable` is listed beside, not inside, the lost-finding count; the majority-per-function baseline learns from the dev part (strong labels, no UNK) leave-one-out, falls back to the pool majority when the function has no other case, ties go to `real`; `needs-human` is a fifth prediction value and never a lost finding.
