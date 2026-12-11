# Defect comparison

| defect | file:line | sast | sast+llm | fuzz | review |
|---|---|---|---|---|---|
| D1 | a.go:10 | found | found | found | found |
| D2 | a.go:30 | found | dropped-by-llm | found | missed |
| D3 | b.go:5 | found | unsure | missed | not-run |
| D4 | b.go:50 | missed | missed | found | unsure |
| D5 | c.go:7 | missed | missed | not-run | not-run |

## Totals per method

| method | found | missed | dropped-by-llm | unsure | not-run | found / n run |
|---|---|---|---|---|---|---|
| sast | 3 | 2 | 0 | 0 | 0 | 3/5 = 60.0% (95% CI 14.7-94.7%, Clopper-Pearson) |
| sast+llm | 1 | 2 | 1 | 1 | 0 | 1/5 = 20.0% (95% CI 0.5-71.6%, Clopper-Pearson) |
| fuzz | 3 | 1 | 0 | 0 | 1 | 3/4 = 75.0% (95% CI 19.4-99.4%, Clopper-Pearson) |
| review | 1 | 1 | 0 | 1 | 2 | 1/3 = 33.3% (95% CI 0.8-90.6%, Clopper-Pearson) |

n = defects the method ran on (not-run excluded). A defect the model dropped or marked unsure counts in n and not as found.

## Overlap (defects by number of methods that found them)

- over {sast, fuzz, review} (of 5 defects): 0 method(s): 1; 1 method(s): 2; 2 method(s): 1; 3 method(s): 1
- over {sast+llm, fuzz, review} (of 5 defects): 0 method(s): 2; 1 method(s): 2; 2 method(s): 0; 3 method(s): 1

- found only by fuzzing (sast missed, review not found): D4
- found only by SAST (fuzz missed, review not found): D3
- found by SAST and dropped by the model (false negatives of the LLM layer, not SAST misses): D2

## Paired exact tests (McNemar exact / sign test on discordant pairs)

| A | B | n both ran | only A found | only B found | p (two-sided) |
|---|---|---|---|---|---|
| sast | sast+llm | 5 | 2 | 0 | 0.5000 |
| sast | fuzz | 4 | 1 | 1 | 1.0000 |
| sast | review | 3 | 1 | 0 | 1.0000 |
| sast+llm | fuzz | 4 | 0 | 2 | 0.5000 |
| sast+llm | review | 3 | 0 | 0 | 1.0000 |
| fuzz | review | 3 | 2 | 0 | 0.5000 |

No method is called better than another here. A difference is only worth mentioning when its p is shown beside it and small; with a few dozen defects the test has little power, so a large p is not evidence of equality.

## Rules

- not-run is never counted as missed: it is left out of n. A defect missing from an input file is not-run.
- plant words: killed-by-seeds and killed-by-fuzz are found; survived and known-blind are missed; harness-error, skip, control-failed, wrong-marker, or a failed control are not-run.
- dropped-by-llm: SAST saw the defect and every finding on it was dropped by the model: a false negative of the LLM layer, shown apart from a SAST miss. unsure: no kept finding, at least one unsure; also review "partial". Neither is found.
- sast = line overlap of a finding with the defect's changed lines, not proof the finding is about the defect.
- Unlabelled SAST findings (overlapping no planted defect) are not false positives and are not used here.
- Intervals are exact Clopper-Pearson 95%; every rate is printed with its k/n.
