# remediate: patch a failing fuzz harness, count it only if verified (ENG-13)

An ops tool. The engine has no model client, key or network and this tool imports nothing from it (standard library
only); removing `ops/remediate/` leaves the engine unchanged. Design rules: `docs/design/ai-harness-generation.md`
3.1, 3.4, 3.7; replay semantics: `docs/design/2026-12-10-reproduction-contract.md` (cold-input mode).
The model runner (`model.go`) is a deliberate **copy** of the small runner of `ops/sastllm`, so the ops tools stay
independent. No real model was called while building it: the tests use a fake model script that prints a fixed reply.

## WARNING: this tool compiles and runs code

It runs `go test` and `go vet` on the module and on **model-written patches**. It therefore refuses to start without
`--i-know-this-runs-generated-code`. Real runs belong **only in an isolated zone** (throwaway VM or container, no
secrets, no network, resource limits). The tool itself isolates nothing beyond what it can: allow-listed environment,
`GOPROXY=off`, `GOTOOLCHAIN=local`, `CGO_ENABLED=0`, a process group per go command that is killed on timeout, work on
a copy. It does not isolate the file system or the network; Linux only (process groups).

## Use

    remediate --i-know-this-runs-generated-code --module DIR --pkg ./PATH --fuzz FuzzXxx --reproducer FILE --out NEWDIR \
        --model-cmd PROG [--model-arg A]... --model-name N --model-version V --temperature T \
        [--attempts 3] [--max-lines 80] [--max-message 2000] [--timeout 120s] [--step-timeout 5m] [--max-reply 65536]

`--reproducer` is a **file name** in `PATH/testdata/fuzz/FuzzXxx/`. It is referred to by name and sha256 only; its bytes
are never printed or stored. Exit code 0 only for `verified-fix`, 1 for any other outcome, 2 for usage or refusal.

## Procedure

0. Before any model: replay the reproducer alone (`go test -run '^FuzzXxx$/^FILE$'`) on a pristine copy. It must fail;
   it is replayed twice more. Passing = `not-reproduced`; failing only sometimes = `flaky`; not running (build error,
   no such subtest) = `error`. None of these calls the model.
1. Prompt (stdin of `--model-cmd`): the failure message (redacted, truncated), the enclosing function of the first
   non-test frame inside the module, the diff rules, and the summary of the previous attempt.
   The model is run directly (no shell) with PATH, LANG, HOME, TMPDIR only; `USAGE in=N out=M` on stderr gives tokens.
2. The reply is data, strict schema `{"patch":"<unified diff>","explanation":""}` (no other keys, no text around it).
   `patch-rejected`: not that schema, a malformed or unsupported diff (renames, deletions, modes, binary, wrong hunk
   counts), more than `--max-lines` changed lines, or a file outside the **scope rule**: only non-test `.go` files
   inside the module; never `*_test.go`, `go.mod`/`go.sum`/`go.work` (not `.go`), the harness file, anything under
   `testdata`, `..` or absolute paths. A command failure/timeout/oversize reply is `model-error`.
3. The patch is applied to a fresh COPY of the module (`patch-did-not-apply` if a hunk does not match; symlinks
   are refused). Then, in order: (a) the reproducer passes, (b) the whole harness corpus passes (every file in
   `testdata/fuzz/FuzzXxx` and the `f.Add` seeds), (c) `go test ./...` of the module, (d) `go vet ./...`.
   Outcomes: `verified-fix`, `repro-still-fails` (a or b), `broke-tests`, `vet-failed`.
4. Guards, reported as `suspicious` instead of `verified-fix` when verification passed (never counts as a fix): the
   patch removes an `if`/`return`/`panic` line and no added line mentions its identifiers, or only deletes; adds
   `recover(`; adds a string, char or byte-list literal that equals a reproducer value (or is a 4+ byte piece of it).
5. Up to `--attempts` (default 3) attempts, each with the previous failure summary. The final outcome is that of the
   last attempt, or `suspicious` if any attempt was.

## Output (`--out` must not exist)

`report.json` (outcome, one-line `verdict`, reproducer name+sha256, pristine replay results, sha256 of the failure
message, per-attempt record), `verdict.txt`, `final.patch` (only for `verified-fix`), `audit/attempt-N/` with
`prompt.txt`, `reply.txt`, `patch.diff`, `record.json` (prompt/reply/patch hashes, model name/version/temperature,
sha256 of the command line, tokens (-1 = unknown), model wall time, stage verdicts with log sha256, flags).
Go output logs are never stored, only their hash. The patch text and the prompt are stored as they are.

## What it does NOT verify

- A passing harness is not a proof of a correct fix: it shows the stored input and the corpus no longer fail. A
  patch can fix the input and be wrong elsewhere; a human reads every `verified-fix`.
- The guards are text heuristics: a weakened condition that still mentions the same names, a special case written as
  `data[0]==5 && len(data)==3`, or a constant split over lines is not caught. `suspicious` is a list for a human.
- Redaction removes the reproducer values (raw and `%q`/Go-quoted) of 3+ bytes from the failure message; other
  encodings (`%x`, base64, a length-only message) are not removed. Short values are not redacted.
- The module's own tests passing does not mean the module has tests for the changed code.
- Isolation is not provided by the tool (see above). Third-party defects go to the private findings flow only.

Tests: `go test ./...` here (about 25 s; compiles and runs the fixture in `testdata/fixture` and its fixed patches in
`testdata/patches`, all written by hand; the fake model only returns them). Guards: `INVARIANTS.d/`.
