# ops/aiharness: harness generation by an external model, judged by the engine

Design: `docs/design/ai-harness-generation.md` (sections 3 and 4). This is the
machinery of ENG-AIH step 1. It does not call a model by itself: a model is a
command you give it. The first experiment (a real model, 20 functions) is a
separate task.

Own Go module (like `ops/harness-gap`), standard library only, no dependency.
The engine has no model client, no key and no network call for this; removing
`ops/aiharness/` leaves `engine/` unchanged (`invariants_test.go` checks that
the engine names no model client).

## What one run does

For every function of the plan (and only those), up to `--attempts` (max 3) times:

1. **Context** (`context.go`, `prompt.go`): from the module source, with go/parser
   and go/ast: the signature, the package-level type declarations it mentions
   (declarations only, no methods), the doc comment, the test functions of the
   module that call it (matched by name, up to 5, 60 lines each) and an optional
   note file. Never the function body, never an issue tracker or advisory. Retry
   prompts add the first 40 lines of the compiler error, or the reason the reply
   was rejected.
2. **Model** (`model.go`): `--model-cmd` is run by `/bin/sh -c`, prompt on stdin,
   reply on stdout. Timeout (`--model-timeout`), output cap (`--max-output`),
   environment allow-list (PATH, HOME, TMPDIR, LANG plus the names in
   `--model-env`). `--model-name`, `--model-version`, `--temperature` are recorded
   verbatim and mean nothing to the tool. A line `USAGE in=N out=M` on the
   command's stderr gives the tokens; with `--price-in` and `--price-out` (per
   million tokens) the cost is computed, otherwise it is `unknown`, never guessed.
3. **Extract and text check** (`extract.go`): exactly one fenced block. The file is
   rejected when it imports `os/exec`, `net` (and `net/...`), `syscall`, `unsafe`,
   `plugin` or `C`, or holds a string literal that is an absolute path, starts
   with `~` or contains a `..` segment. A text check, not a security boundary: the
   isolated zone is.
4. **Stages** (`stages.go`), in a throwaway copy of the module, `GOPROXY=off`,
   allow-listed environment, own process group, timeout, killed on expiry:
   - `compile`: `go test -c` (builds, does not start the binary, so no `init`
     of the generated file runs). The only step without `--isolated`; the verdict is
     then `compile-only`.
   - `validate`: `crbx-fz check --seeds --json` on the generated package: it has a
     fuzz target and its starting inputs run clean.
   - `quick` and `planted`: `crbx-fz plant` with the plan's defect patch: the
     control (the harness fuzzed briefly on the clean library, no unexplained
     failure) is the quick criterion, the defect row (`killed-by-seeds|fuzz`) is
     the planted-defect criterion.
   - `health`: `crbx-fz health --harness aiharness --json`; kill rate = killed
     over changed copies, compared with `--threshold`.
   Everything after `compile` runs generated code and **requires `--isolated`**.
5. **Success** (`decide.go`): builds and validates, quick run clean, kill rate at
   or above the threshold, planted defect caught. A function that builds but
   fails the later criteria is a failure, with the reasons. A `control` function
   is never a success: verdict `rejected-control`; if every stage passed it is
   flagged `ANOMALY` (counted as `control-anomalies` in the totals) for a person.

Deviations from the wording of the design, because of what the verbs accept:
`crbx-fz harness` and `crbx-fz quick` generate their own harness and cannot take
an external file, so the validation stage is `check --seeds` and the
quick stage is the control run of `plant`. Nothing in the engine was changed.
What `check --seeds` does not verify: the engine's planted panic of `harness`.
The planted defect comes from the plan's patch instead.

## Usage

```
cd ops/aiharness && go build -o aiharness .
aiharness --module DIR --lib NAME --plan plan.tsv --report out/report.tsv \
  --model-cmd './my-model.sh' --model-name M --model-version V --temperature 0 \
  --threshold 0.5 [--functions functions.tsv] [--only id1,id2] \
  [--price-in 3 --price-out 15] [--crbx-fz PATH] --isolated
```

`--threshold` is required: it is set before the run. The report and
`out/report-audit/` are never overwritten (a second run needs new names). The
module is copied, never built in place. Without `--isolated` only the compile
step runs.

## Plan file (pre-registration)

Tab-separated, header line required, `#` lines and blank lines ignored.

| column | meaning |
|---|---|
| `lib` | library name, as in `functions.tsv` and `--lib` |
| `id` | function id as in `functions.tsv` (`pkg.Func` or `pkg.Type.Method`) |
| `role` | `target` or `control` (a control must be rejected) |
| `defect` | optional: patch file (`patch -p1`, relative to the plan file) planting the defect for this function; without it the planted criterion cannot pass |
| `note` | optional: text file with the template catalogue's failure, put into the prompt |

Only listed functions run. `--only` with an id that is not in the plan is
refused before anything runs (exit 2, the model is not called). The sha256 of the
plan file is in every audit record. With `--functions`, each plan function must be
a row of `functions.tsv` (`lib id kind status scope primary_code all_codes detail`).

## Report and audit

Report TSV: `lib id role builds validates kill_rate planted_caught attempts
tokens_in tokens_out cost verdict reason`, one row per function, then a line
`# totals functions=... success=... failure=... compile-only=... rejected-control=...
control-anomalies=... tokens_in=... tokens_out=... cost=...`. Verdicts: `success`,
`failure`, `compile-only`, `rejected-control`. Unknown tokens or cost are `unknown`.

Audit: `REPORT-audit/LIB/ID/attempt-N/` with `prompt.txt`, `reply.txt`,
`harness_test.go` (the extracted file), `record.json`: plan sha256, engine commit
(read from the build info of `crbx-fz`, or `unknown`), model name/version/temperature,
hash of the model command (the command line itself can hold a secret and is not
stored), sha256 of prompt, reply and file, per-stage verdict, tokens, wall time,
cost. Retries are separate directories.

**Registry rule:** no crash input bytes in any record or report. Stage logs are a
verdict and a sha256; only the compile stage keeps its first 40 lines (compiler
errors, work path replaced by `$WORK`); `plant` outputs are read for the
`outcome` column only; a crash is recorded by class and hash. The throwaway copies
(deleted at the end unless `--keep-work`) can hold crash inputs.

## Tests

`go test ./...` here uses a fake model script and the synthetic module in
`testdata/mini`. The end-to-end tests build `crbx-fz` from `../../engine` (offline;
they are skipped when that fails), then run it on throwaway copies; they take a
few minutes. No real model, no network.
