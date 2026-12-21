# Parity run: oracle-health.sh against `crbx-fz plant --mode seeds`

Step 3 of `docs/design/2026-12-11-one-rig-oracle-health-plant-unification.md` (ENG-RIG-3).
**A parity run is a measurement. It needs the owner's explicit "yes" and `GATE=ALLOW` on pve01. Nothing in this repository runs it; `crbx-fz parity` only compares two result files.**

## Commands (owner, on pve01, isolated zone, seeds only, no fuzzing time)

1. Bash side, on a keyorix checkout (as today, non-heavy entries):
   `GATE=ALLOW scripts/fuzzing/oracle-health.sh ...` and keep its output.
2. Convert that output with `crbx-fz parity convert --from oracle-health-bash --in OH.txt --out BASHDIR` (or `--from oracle-health-json` for the `tools/oraclehealth` report), which writes `BASHDIR/results.tsv`, one line per entry: `id<TAB>word`, where `word` is an oracle-health word (`DETECTED`, `MISSED`, `KNOWN-BLIND`, `BLIND-FIXED`, `WRONG-MARKER`, `CONTROL-RED`, `PLANT-STALE`, `PLANT-BROKEN`, `SKIP`) or a unified word. `#` lines and a header `id<TAB>outcome` are ignored.
3. Engine side, same entries, same checkout:
   `crbx-fz plant --mode seeds --entries KEYORIX/scripts/fuzzing/oracle-health/entries.d --isolated --out ENGDIR ...` (flags as in `engine/README.md`, "Plant seeds mode and entries"). The gate reads `ENGDIR/results.tsv`.
4. Gate: `crbx-fz parity --bash-results BASHDIR --entries ENGDIR/results.tsv [--allow ALLOW.tsv]`

Exit 0: every entry is the same or covered by the allowlist. 1: a difference not allowed (or a stale allowlist row). 2: bad input (unknown outcome word, duplicate id, short row, allowlist row without a reason). The table lists every non-same entry: `different`, `only-in-bash`, `only-in-engine`.

`ALLOW.tsv`: `id<TAB>reason`, one per accepted difference (for example a heavy entry the engine skips). A row that covers no difference is itself reported and fails, so the list cannot become a blanket pass. Classify each difference as the design asks: engine bug, script bug, or documented difference (allowlist).

## What the gate proves

- For every entry present in both results, both outcomes, after mapping to the unified vocabulary (`engine/outcome`), are equal or the difference is listed with a reason.
- No entry is silently dropped on either side.

## What it does not prove

- That either run was done correctly: the gate trusts both files. A wrong checkout, a different tree or stale files compare "clean".
- Anything about fuzzing, heavy entries (nightly host), `health`, or entries that need Postgres unless both sides ran them.
- That the converter of step 2 is faithful.
- The `detail` text, the marker text itself, or timing; only the outcome word.
- `BLIND-FIXED` and `killed-by-seeds` are the same word after mapping; the cleaning flag is not compared.

## Open: the bash output fixture

The converter exists (`crbx-fz parity convert`, ERCONV1) but was built from the documented words and formats; no real oracle-health output was available in this repository. Before the first run, feed it one real, small output from keyorix: if it rejects the layout (`id` then `WORD` on each line; JSON `mutants[]` with `id` or `name` and `verdict`), adjust the converter, not the sample, and keep that sample as a fixture in `engine/parity/testdata`.
