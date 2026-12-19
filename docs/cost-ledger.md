# Cost ledger

How much a defect cost, computed from our own records instead of a retro estimate.
Code: `engine/telemetry/cost*.go`, `engine/cmd/crbx-fz/costcmd.go`. Schema: `cost.json`, version 1.

## What is recorded

One optional file per run directory, `cost.json`, next to `manifest.json`. Every field except `schema` may be absent;
an absent field means **not recorded**, never zero.

| field | unit | written by |
|---|---|---|
| `server_eur_per_hour` | EUR/h | `crbx-fz record --price-per-hour` (only when the price is above 0) |
| `hours` | h | `crbx-fz record`: manifest start to end |
| `server_eur` | EUR | `crbx-fz record`: hours times the rate |
| `model_usd_equiv` | USD | whoever ran the model step (for example `kx-cost.py`): the API **list-price equivalent** of the tokens, not cash paid |
| `tokens_in`, `tokens_out` | count | the same |
| `triage_minutes` | min | a person, with `crbx-fz note-triage` |
| `currency_note` | text | free note on the numbers above (short, plain characters) |

Server money is EUR, model money is USD. They are never added together anywhere in the output.

`record` writes `cost.json` only when it was given a price and the run has an end. A run recorded without a price
writes exactly the files it wrote before the ledger existed (`TestRecordWithoutPriceWritesNoCost`,
`TestReportWithoutCostUnchanged`). `manifest.json` stays schema 1; the ledger does not touch it.

Server prices come from `scripts/measurement-day/prices.tsv` (host, EUR per hour, note). The measurement-day
`md_record_self` looks the host up by `MD_HOST_ID` or `hostname -s`; `MD_PRICE_PER_HOUR` overrides the table. A host
with price `unrecorded` (or no row) passes 0, which `record` treats as "no price".

## What is not recorded, and why

- **Model cost is not measured by the engine.** The engine does not call a model; the tokens come from the session
  logs, so `model_usd_equiv` and the token counts have to be added by the step that has them. Until then they read
  `unrecorded`.
- **Hardware we own** (`pve01`) has no hourly price in the table: there is no agreed figure. The row says
  `unrecorded` on purpose, so nobody reads a made-up 0.
- **Triage time is only what a person notes.** There is no clock on a person; `note-triage` makes adding minutes a
  one-line command, and what is not noted stays `unrecorded`.
- **Idle and setup time of a machine** that no `record` wrapped is not in any run, so it is not in any total.

## Adding a person's triage time

    crbx-fz note-triage --records <records dir> <run id> <minutes>

`<run id>` is the run directory name (for example `20-pd2-110500`), or its path below the records directory when the
same name occurs in two campaigns. `CRBX_RECORDS` can stand in for `--records`. Minutes add up over several calls.

## Reading the summary

    crbx-fz cost summarize <records dir>
    crbx-fz cost summarize --findings <registry findings dir> --map <map.tsv> <records dir>

The records directory holds run directories anywhere below it (for a measurement day that is
`$MD_RES/telemetry/`, or the directory of several days). Grouping:

- campaign: the directory above `telemetry/` (the measurement-day id), else `unrecorded`;
- target: the one id the run started events for, else `unrecorded`;
- step: the run directory name without its `-HHMMSS`.

A cell is a sum of the runs that have the number. `unrecorded` means no run has it. `3.10 (1 of 3 runs, lower bound)`
means only 1 of 3 runs has it, so the real total is at least that.

With `--findings` and `--map` it adds the cost per credited defect. The mapping is a TSV, one pair per line,
`run id<TAB>KFZ id` (`#` lines are ignored). A defect is credited when `KFZ-*.json` in the findings directory holds
it with disposition `active`; everything else the mapping names is listed under "Mapping problems", not credited.

    cost per defect = sum of the column over the runs / D        (D = credited defects)

- **all-in**: every run in the records directory counts, the runs that found nothing too. This is the price of a defect.
- **attributed**: only the runs the mapping ties to a credited defect. This is a lower bound of that price.

Each currency and each unit has its own line (server EUR, model USD-equivalent, triage minutes, hours); they are
never summed into one number.

## The rule

**Tokens only is a lower bound.** The model column (list-price equivalent of tokens) is never the cost of a defect by
itself: server hours and triage time are separate columns and are added to the picture, not folded into the
tokens. A figure that quotes tokens only has to say so.

## Fixtures

`engine/telemetry/testdata/cost/` is synthetic: invented ids, invented numbers, no findings text and no crash bytes.
`summary.golden.md` there is the expected output; `go test ./telemetry -run TestSummarizeGolden -update` rewrites it.
