# Calibration coverage check for resource budgets (draft, 2026-12-10)

Status: draft for review (2026-12-10). Inputs are named by record id and hash, never by bytes.

## 1. Why

The pgx budget alerts of 2026-12-10 (cold allocations 1.44-1.67 MB against ceilings of 1.396-1.422 MB) had a different cause than the one first assumed. `FIX-PGX-BUDGET-1` refuted the warm-pool explanation: the cost is 24 bytes per claimed DataRow field from a 16-bit count (up to 1,572,840 bytes), the same cold and warm, and the calibration corpus never contained a large claimed count, so the budgets were too tight for that branch. The 2026-11-18 note already states the rule ("the calibration corpus must reach every branch the fuzzer can reach") and the SSL case broke it (89 KB against a 77 KB budget). A rule written in a note was broken twice; it needs a check.

## 2. The check

For each resguard-budgeted target:

1. run the calibration corpus alone and record covered basic blocks of the target package and its direct protocol dependencies (`go test -coverprofile` with the same entry point);
2. run the accumulated fuzz corpus (queue plus saved inputs) once and record covered blocks the same way;
3. report the blocks covered by the fuzz corpus and not by calibration, grouped by function, with the allocation measured for the first input that reached each group (cold process, one input).

Gate: a budget file whose calibration misses blocks that the fuzz corpus reaches is reported by `resguard audit` as "calibration gap" with the list. Whether it fails the build is a decision (section 5); a first version only reports.

## 3. Hostile seed classes

Independent of coverage, calibration must include one seed per class: a length-prefix at its maximum, a length-prefix just over the product's own cap, nested structures to depth, repeated small units, an empty message. Missing classes are reported even when coverage cannot show them (a branch reached with a small length reads as covered).

## 4. Measured cold, as the contract says

Calibration numbers come from a fresh process with one input (cold-input mode), after an explicit unmetered warm-up only for one-time initialisation that is not part of the cost being judged (the SSL lesson). The formula stays: ceiling = floor x 4 + 1 MiB.

## 5. Limits and open points

- Coverage shows blocks, not cost: a block reached with a small input does not prove the large-input cost was measured. Section 3 covers this partly.
- Not verified: how long the coverage run takes for the larger packages, and whether native fuzz coverage output is stable enough to compare.
- `FIX-PGX-BUDGET-1` (keyorix #5413, corobix-private #72) recomputes the four pgx ceilings from the wire-format bound and adds claimed-size seeds; `FIX-METERS-STATE-1` found no other cold failure on main in 1,354 meter rows. Neither adds this check.

## 6. Decisions needed

1. Report-only first, or fail the build for a calibration gap from the start. Proposal: report-only for two weeks, then fail.
2. Which targets first: the five pgx/mysql targets of 2026-11-18, then the rest by budget file.
