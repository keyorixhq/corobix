# Cost summary

4 runs. Server money is EUR, model money is USD at API list price; they are never added.
`unrecorded` means nobody wrote the number down; it is not zero. A sum marked "lower bound" misses some runs.

## By campaign

| campaign | runs | hours | server EUR | model USD-equiv | tokens in | tokens out | triage min |
|---|---|---|---|---|---|---|---|
| 2026-12-10T0900Z | 3 | 3.50 | 0.96 (2 of 3 runs, lower bound) | 3.10 (1 of 3 runs, lower bound) | 120000 (1 of 3 runs, lower bound) | 8000 (1 of 3 runs, lower bound) | 15.00 (1 of 3 runs, lower bound) |
| 2026-12-11T0900Z | 1 | unrecorded | unrecorded | 0.50 | 10000 | 2000 | unrecorded |

## By target

| target | runs | hours | server EUR | model USD-equiv | tokens in | tokens out | triage min |
|---|---|---|---|---|---|---|---|
| target-a | 1 | 2.00 | 0.64 | 3.10 | 120000 | 8000 | 15.00 |
| target-b | 1 | 1.00 | 0.32 | unrecorded | unrecorded | unrecorded | unrecorded |
| unrecorded | 2 | 0.50 (1 of 2 runs, lower bound) | unrecorded | 0.50 (1 of 2 runs, lower bound) | 10000 (1 of 2 runs, lower bound) | 2000 (1 of 2 runs, lower bound) | unrecorded |

## By step

| step | runs | hours | server EUR | model USD-equiv | tokens in | tokens out | triage min |
|---|---|---|---|---|---|---|---|
| 10-eng3-scaling | 1 | unrecorded | unrecorded | 0.50 | 10000 | 2000 | unrecorded |
| 20-pd2 | 2 | 3.00 | 0.96 | 3.10 (1 of 2 runs, lower bound) | 120000 (1 of 2 runs, lower bound) | 8000 (1 of 2 runs, lower bound) | 15.00 (1 of 2 runs, lower bound) |
| 25-eng1v | 1 | 0.50 | unrecorded | unrecorded | unrecorded | unrecorded | unrecorded |

## By total

| total | runs | hours | server EUR | model USD-equiv | tokens in | tokens out | triage min |
|---|---|---|---|---|---|---|---|
| all | 4 | 3.50 (3 of 4 runs, lower bound) | 0.96 (2 of 4 runs, lower bound) | 3.60 (2 of 4 runs, lower bound) | 130000 (2 of 4 runs, lower bound) | 10000 (2 of 4 runs, lower bound) | 15.00 (1 of 4 runs, lower bound) |

## Cost per credited defect

Credited defects D = 2 (KFZ-2026-0001, KFZ-2026-0003).

Formula, one line per currency, never added together:

    cost per defect = sum of the column over the runs / D

- all-in: every run below the records directory counts, the dry ones too (the price of a defect)
- attributed: only the runs the mapping ties to a credited defect (a lower bound of the price)

all-in:

- server: 0.96 / 2 = 0.48 EUR per defect, lower bound, 2 of 4 runs recorded
- model: 3.60 / 2 = 1.80 USD-equiv per defect, lower bound, 2 of 4 runs recorded
- triage: 15.00 / 2 = 7.50 min per defect, lower bound, 1 of 4 runs recorded
- hours: 3.50 / 2 = 1.75 h per defect, lower bound, 3 of 4 runs recorded

attributed:

- server: 0.96 / 2 = 0.48 EUR per defect
- model: 3.10 / 2 = 1.55 USD-equiv per defect, lower bound, 1 of 2 runs recorded
- triage: 15.00 / 2 = 7.50 min per defect, lower bound, 1 of 2 runs recorded
- hours: 3.00 / 2 = 1.50 h per defect


Tokens only is a lower bound: server hours and triage minutes are separate columns.

Mapping problems:

- mapping line 3: KFZ-2026-0002 has disposition "duplicate", not credited
- mapping line 5: KFZ-2026-0999 is not in the registry, not credited
- mapping line 6: no run "no-such-run"
