# sastllm: LLM review of SAST findings (ENG-11)

An ops tool. The engine has no model client, key or network; this tool imports only `engine/sast` (the candidate
format and the line-overlap rule of `crbx-fz sast compare`). Removing `ops/sastllm/` leaves the engine unchanged.
Design rules: `docs/design/ai-harness-generation.md` 3.1, 3.4, 3.7. Standard library only. No real model was called
while building it: all tests use a fake model script.

## run

    sastllm run --candidates cands.json --module DIR --out NEWDIR \
        --model-cmd /path/to/prog [--model-arg A]... [--model-env NAME]... \
        --model-name N --model-version V --temperature T \
        [--window 40] [--passes N] [--timeout 120s] [--max-reply 65536] [--price-in P] [--price-out P] [--json]

`cands.json` is what `crbx-fz sast ingest --candidates` writes. For each finding the prompt holds: tool, rule, level,
message; `--window` source lines each side (default 40); the enclosing Go function (body included, at most 200 lines);
callers in the same module found with go/parser (names and positions only, by name, so a same-named method of another
type is listed too). The model command is run directly (no shell) with the prompt on stdin; the reply is read from
stdout. Environment: PATH, LANG, HOME and TMPDIR (an empty directory) only, plus the variables named with
`--model-env NAME` (repeatable; for example USER and LOGNAME for a `claude -p` wrapper). Rules: the name matches
`^[A-Z][A-Z0-9_]*$`; names with KEY, TOKEN, SECRET, PASSWORD, PASSWD, CREDENTIAL, or starting AWS_, GITHUB_, GH_,
ANTHROPIC_, OPENAI_, SSH_, DYLD_, and LD_PRELOAD / LD_LIBRARY_PATH are refused; HOME, TMPDIR, LANG, PATH are the runner's
own; a name not set here is an error (exit 2, before anything is written). The audit record has `env_names`, never values. `USAGE in=N out=M` on stderr gives tokens
(otherwise `tokens_known` is false); cost = tokens x the price flags.

`--passes N` (default 1, at most 9) asks the model N times per finding and combines the answers: `drop` only if every
pass is a valid `drop`; otherwise `keep` if any pass says `keep`; otherwise `unsure` (a rejected reply counts as a
non-drop). `summary.json` has `Disagree`, the number of findings whose passes did not all agree; the audit record
has a `passes` list (one entry per call, tokens and cost summed on top). With one pass nothing changes.
Why: a single pass flipped on the same finding in earlier runs, and in one confirmed upstream bug a single drop would
have hidden it (see the PR discussion).

Reply schema (strict):

    {"verdict":"keep|drop|unsure","reason":"...","data_path":[{"file":"","line":0,"note":""}]}

Not valid JSON of this shape, a verdict outside the set, a data_path step outside the module (resolved, symlinks
included) or on a line that does not exist, a failed/timed-out/oversized command: the finding is `unsure`
(`reply_rejected` says why), never `drop`.

Output (NEWDIR must not exist; the input file is only read):

- `findings.json`: keep and unsure findings, candidates format plus `verdict`, `reason`, `data_path`, `reply_rejected`
- `dropped.json`: findings the model dropped (audit list, not deleted)
- `audit/NNNN.json`: prompt, reply, sha256 of both, model name/version/temperature (verbatim), tokens, cost, wall time
- `summary.json`

## eval

    sastllm eval --candidates findings.json --candidates dropped.json --defects DIR [--window 0] [--json]

`DIR` is a plant defects directory (`patches/<id>.patch`). A finding whose lines overlap a changed range of a planted
defect (same `sast.PatchRanges` / `sast.Overlaps` as `crbx-fz sast compare`) is labelled TP, otherwise **unlabelled**.
Reported: TP kept / dropped / unsure (a dropped TP is a false negative of the model), unlabelled kept / dropped /
unsure, totals, and per defect whether every finding on it was dropped (`lost`).

What it does not verify: **unlabelled does not mean false positive.** It may be a real defect nobody planted, so a
dropped unlabelled finding is not shown to be a correct drop. TP is line overlap, not proof that the finding is about
the planted defect. The tool says nothing about the quality of a real model; the tests use a fake with known behaviour.

Tests: `go test ./...` in this directory. Guards are listed in `INVARIANTS.md`.
