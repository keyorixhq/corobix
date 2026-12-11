# compare: SAST vs SAST+LLM triage vs fuzzing vs review on one defect set (ENG-12)

An ops tool, standard library only (it does not import the engine: it reads the JSON/TSV the other tools wrote).
It RUNS NOTHING: no scanner, fuzzer or model. Removing `ops/compare/` leaves the engine unchanged.

    compare --defects defects.tsv \
        [--sast-compare sast.json]        # crbx-fz sast compare --json
        [--sastllm-eval eval.json]        # sastllm eval --json
        [--plant-results results.tsv [--plant-controls controls.tsv] [--gen G] [--lib L]]
        [--review review.jsonl] [--json-out NEW.json] [--md-out NEW.md]

Inputs and their real schemas (read from the code, not guessed):

- `defects.tsv`: header with `id` and `file:line`; other columns are not read.
- `sast compare --json`: `{"summary","window","results":[{"id","verdict":"SEEN|NOT-SEEN","hits":[...]}]}`.
- `sastllm eval --json`: `{"Defects":[{"id","findings":{"Keep","Drop","Unsure","NoVerdict"},"lost"}],...}`.
  The findings.json + dropped.json form is not read directly: run `sastllm eval --candidates findings.json
  --candidates dropped.json --defects DIR --json` first (it needs the patches).
- plant: `crbx-fz plant` has no JSON output; it writes `results.tsv` (`defect gen lib outcome detail rerun first`)
  and `controls.tsv`. Both are read (detail never). A JSON list `[{"defect","outcome"}]` is accepted too.
  Note `crbx-fz health` reports changed copies of a function, not planted defect ids, so it is not an input.
- `--review`: one JSON object per line `{"id":"P01","found":"yes|no|partial"}`.

Cells: `found`, `missed`, `dropped-by-llm`, `unsure`, `not-run`. Mapping: sast SEEN/NOT-SEEN; sast+llm: a kept
finding = found, else unsure, else (all dropped) dropped-by-llm, no finding = missed; fuzz: killed-by-seeds and
killed-by-fuzz = found, survived/known-blind = missed, anything else (harness-error, skip, control-failed,
wrong-marker, failed control) = not-run; review: yes/no/partial (partial = unsure).

Rules: `not-run` is never counted as `missed` (it is not in n). A dropped TP is a false negative of the LLM layer
and is listed apart from a SAST miss. Unlabelled SAST findings are not false positives. Every rate prints as
`k/n = p% (95% CI lo-hi%, Clopper-Pearson)`, and with n = 0 as `n/a (n=0)`. No "better": every pair of methods gets
a two-sided exact McNemar (sign) test on the defects both ran on, with both discordant counts; with 20 defects it
detects only large differences. The seeds-vs-fuzz split is not shown (the fuzz column is the plant kill rate).
`sast` is line overlap, not proof the finding is about the defect.

## Reproduce the planted-defects comparison on ai-harness-5 (do not run here)

Everything that runs code goes in an isolated zone (fz-runner) after the owner's go-ahead; this tool only joins the files.

    # 1. clean libraries and defects (experiments/ai-harness-5)
    experiments/ai-harness-5/mkclean.sh /srv/h5/clean
    # 2. SAST, per library (gosec shown; semgrep needs --semgrep-config)
    crbx-fz sast ingest --run --tool gosec --sarif /srv/h5/pkcs7.sarif --module /srv/h5/clean/pkcs7 \
        --candidates /srv/h5/pkcs7-cands.json
    crbx-fz sast compare --sarif /srv/h5/pkcs7.sarif --defects experiments/ai-harness-5 --module /srv/h5/clean/pkcs7 \
        --json > /srv/h5/sast.json
    # 3. LLM triage and its evaluation
    sastllm run --candidates /srv/h5/pkcs7-cands.json --module /srv/h5/clean/pkcs7 --out /srv/h5/triage \
        --model-cmd MODEL --model-name N --model-version V --temperature 0 --passes 3
    sastllm eval --candidates /srv/h5/triage/findings.json --candidates /srv/h5/triage/dropped.json \
        --defects experiments/ai-harness-5 --json > /srv/h5/eval.json
    # 4. fuzzing (plant kill rate), isolated zone only
    experiments/ai-harness-5/run-heldout.sh --ai3 AI3DIR --ai4 AI4DIR --out /srv/h5/plant
    # 5. the comparison (reads files only)
    ops/compare/compare --defects experiments/ai-harness-5/defects.tsv --sast-compare /srv/h5/sast.json \
        --sastllm-eval /srv/h5/eval.json --plant-results /srv/h5/plant/results.tsv \
        --plant-controls /srv/h5/plant/controls.tsv --gen AI-4 --lib pkcs7 \
        [--review /srv/h5/review.jsonl] --md-out /srv/h5/table.md --json-out /srv/h5/table.json

SAST is run per library, so steps 2-3 are repeated for jwt and toml and the files joined per library; the defect
list covers all 20, so a library whose files are missing is `not-run`, not `missed`. `--gen`/`--lib` must select
one row per defect (a defect twice is refused). Build: `cd ops/compare && go build -o compare .`.

## Tests

`go test ./...`. `testdata/` holds a five-defect set with a `not-run` cell, a dropped TP (D2) and a defect nobody found
(D5); `golden.md` / `golden.json` are checked in (`COMPARE_UPDATE=1` rewrites them; review the diff). The expected
cells, rates, Clopper-Pearson intervals (published table values; closed forms for k=0 and k=n) and exact p-values
are hard-coded in `TestHandComputed`. Red/green: see `INVARIANTS.d/`.
