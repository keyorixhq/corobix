# AI-HARNESS-3: can a model write a usable fuzz harness for a "residue" function

Phase A (this PR): generation and compile checks only. Nothing generated was run.
Phase B (running the harnesses) needs a separate yes from the owner and GATE=ALLOW.

## Question measured in phase A

Given only the allowed inputs for a function, does the model produce a harness in
the engine's hand-written format that (a) builds, (b) passes the engine's static
check (`crbx-fz check`, no `--seeds`, runs nothing), and, for accessors, (c) does
it decline to write one. Whether a harness finds anything is NOT measured.

## Model under test

This session itself (Sonnet 5.5, `claude-sonnet-5-5`). Contamination caveat: the
model knows pkcs7, golang-jwt, google/btree and go-toml from training, so API
knowledge outside the input file cannot be excluded. The input file excludes the
function body and other library source only by construction of the file, not by
the model's memory.

## Items

25 functions (`ops/ai-harness-3/functions.tsv`):

- 1–15 `residue`: the AI-HARNESS-2 templates refused them.
- 16–20 `control-assumption`: functions the catalogue handled with a template.
- 21–25 negative controls: public accessors without inputs, chosen by a rule
  (sha256 ranking, salt `ai-harness-3:negative:`, first five), not by hand.

## Input enforcement

`ops/ai-harness-3/main.go` (`prepare-inputs`) writes one file per function into
`inputs/`: signature printed with the body removed (`Body=nil` before printing),
doc comment, declarations of the types in the signature (same module to depth 2,
stdlib from GOROOT, third-party only named), up to 8 calls from same-module
`_test.go` files, and the AI-HARNESS-2 template attempt with its refusal code.
`inputs.tsv` lists the files; `MANIFEST.sha256` holds the hashes. Harnesses were
written from those files only.

## Attempts

Up to 3 attempts per function; an attempt may use only the previous compiler or
check error. `ops/ai-harness-3/compile.sh LIB FUNDIR ATTEMPT` appends one line to
`results-attempts.tsv` and keeps each attempt's source and log under `attempts/`.

Compile check, never executing the harness: text check refusing imports of
`os/exec`, `net`, `syscall`, `unsafe`; `go vet`; `go test -run '^$' -c`;
`crbx-fz check` without `--seeds`. Environment: `GOPROXY=off GOSUMDB=off
GOFLAGS=-mod=mod`, libraries from the module cache. The `internal/` go-toml
packages are only importable from inside the module, so those three harnesses are
compiled in a throwaway copy of the module under `.scratch/` (the module cache is
not written). The test binary is deleted after the build.

## Thresholds (from AI-HARNESS-2), applied to the measured part only

Builds on residue items: success ≥ 8/15, stop < 5/15, 5–7 inconclusive.
If ≥ 3 of 5 assumption controls are contradicted: count 77 firm templates, not
108. No negative control may be accepted.

Phase A cannot decide the experiment: "builds" says nothing about whether the
harness exercises the function or finds defects.
