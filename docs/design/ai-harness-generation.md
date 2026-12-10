# AI-generated harnesses for signatures `discover` cannot cover

Status: design note, 2026-12-10. Nothing here is implemented. The measurement behind it is `ops/harness-gap/` (reproducible with `ops/harness-gap/run.sh OUT`). Labels used below: **measured** (a number produced by that script or by `crbx-fz harness`), **read** (taken from reading the code of the library by hand), **guess** (not measured; the first experiment is meant to replace it).

## 1. What was measured

Four libraries, picked for different shapes: `pkcs7` (parser plus builder, bytes in), `jwt/v5` (parser with callbacks and interfaces), `google/btree` (generic container), `go-toml/v2` (parser, encoder, streaming `unstable` parser). Versions are in `run.sh`. "Exported" counts exported functions and methods. "Excluded" are methods on unexported receiver types, which `discover` skips by design. "Covered" means `discover` reports the symbol `fuzzable`. Covered targets were also run through `crbx-fz harness`: 63 of 67 symbols validated; the 4 that did not are `test.Load*FromDisk` helpers of jwt (file-loading test support, not public API).

| library | exported | excluded | in scope | covered | not covered | covered of in scope |
|---|---|---|---|---|---|---|
| pkcs7 | 37 | 10 | 27 | 22 | 5 | 81% |
| jwt-v5 | 88 | 5 | 83 | 32 | 51 | 39% |
| btree | 47 | 0 | 47 | 0 | 47 | 0% |
| go-toml-v2 | 88 | 7 | 81 | 13 | 68 | 16% |
| **all** | 260 | 22 | 238 | 67 | 171 | 28% |

Public packages only (internal and test-support left out): 207 in scope, 62 covered (30%), 145 not covered.

Why the 171 are not covered. One primary code per function, first match in the order of the columns; the engine's own reason is the first failing parameter only, so this is a separate go/types classification (`ops/harness-gap/main.go`).

| library | cgo | generic | func-valued | ctx/time | interface | io | opaque struct | ctor/setup | other | total |
|---|---|---|---|---|---|---|---|---|---|---|
| pkcs7 | 0 | 0 | 0 | 1 | 0 | 0 | 2 | 0 | 2 | 5 |
| jwt-v5 | 0 | 0 | 7 | 2 | 5 | 0 | 6 | 16 | 15 | 51 |
| btree | 0 | 24 | 8 | 0 | 5 | 0 | 1 | 6 | 3 | 47 |
| go-toml-v2 | 0 | 3 | 1 | 2 | 9 | 0 | 6 | 28 | 19 | 68 |
| **all** | 0 | 27 | 16 | 5 | 19 | 0 | 15 | 50 | 39 | 171 |

Per-function names and codes: `functions.tsv` in the report directory (`lib id kind status scope primary_code all_codes detail`). A function can carry several codes (column `all_codes`); counted that way, interface is 32 and opaque 19.

Limits of the sample (all **measured** facts about the sample, not about Go in general): cgo and io-with-state have zero cases, so nothing here says how common they are. `other` (39) is mostly trivial: 20 accessors with no input, 16 scalar-only functions, 3 slices of non-bytes. Those need no model; they are not worth a harness. The realistic target for AI generation is therefore the 132 functions with any other primary code (171 minus 39), 77% of the uncovered.

## 2. Ten functions analysed by hand (read, not run)

| # | function | code | what the harness needs | mechanical or judgement |
|---|---|---|---|---|
| 1 | `jwt.Parser.ParseWithClaims` | func-valued | a `Keyfunc`. Return a fixed key table selected by the token's `alg`/`kid`; claims a `MapClaims` | mechanical for the callback shape; judgement for which key type each alg wants |
| 2 | `jwt.Validator.Validate` | interface | a `Claims` value. `MapClaims` and `RegisteredClaims` are the library's own implementations | mechanical: pick implementations of the interface found in the same module |
| 3 | `jwt.Token.SignedString` | interface (`any` key) | a key whose type matches the signing method (HMAC `[]byte`, RSA, EC, Ed25519) | judgement: the type behind `any` is only in the doc comment |
| 4 | `jwt.WithTimeFunc` / `jwt.NewNumericDate` | func / time | fixed clock; a `time.Time` from the seed | mechanical: a clock option and a seed-derived time are a template |
| 5 | `pkcs7.PKCS7.Decrypt` | opaque | `*x509.Certificate` plus matching `crypto.PrivateKey` | judgement: the pair must match the content in the seed; key generation is mechanical, the matching is not |
| 6 | `pkcs7.PKCS7.VerifyWithChainAtTime` | ctx/time | cert pool plus a verification time inside the certificate validity | mechanical once a certificate fixture exists; the time bound is judgement |
| 7 | `btree.BTreeG[T].ReplaceOrInsert` | generic | an instantiation and a `LessFunc` | mechanical for `int` and `string`; judgement whether another `T` would behave differently |
| 8 | `btree.BTree.Ascend` | func-valued | an iterator callback returning bool | mechanical: record the item, stop on a seed bit |
| 9 | `unstable.Parser.Reset` / `Expression` / `NextExpression` | setup | `Reset(data)` then a bounded loop over `NextExpression` | mechanical as a chain (it is the same shape `discover` already builds for producer then method); judgement for the loop bound and what to read from each expression |
| 10 | `toml.Encoder.Encode` | setup, io, `any` | a writer and a value to encode | judgement: the value must come from some generator of Go values; round trip with `Unmarshal` is the oracle |

What the ten say about the split:

- **Mechanical (a fixed template plus a type switch fills it):** callbacks with a known shape (1, 4, 8), interface parameters that have implementations in the same module (2), time and clock parameters (4, 6), generic instantiation with a basic type (7), constructor then method chains (9). A template with a small catalogue would cover these without a model. This is the cheaper next step than AI and is **a guess** until counted: I read 10 functions, not 132.
- **Judgement (needs reading the doc comment or tests):** `any`-typed arguments whose real type is only documented (3, 10), fixtures that must match each other (5), numeric bounds and loop bounds (6, 9), choosing between instantiations (7).
- Not seen in the ten, so not claimed: cgo, io streams with state.

Consequence: part of the 132 does not need a model. Proposal: build the template catalogue first (separate task, in the engine, deterministic), and give the model only what the catalogue cannot fill. The measurement here does not say what share that is.

## 3. Design

### 3.1 Where the AI lives
Only in `ops/`. A new tool under `ops/` (name open, e.g. `ops/aiharness/`) calls the model and writes harness files. `engine/` gets no model client, no API key, no network call and no new dependency. Removing `ops/aiharness/` leaves the engine unchanged.

### 3.2 What the engine checks
The engine does not know a model made the file. The generated harness goes through the existing stages and only their verdicts count:

1. `harness` validation: compiles, seeds run clean, a planted panic is seen (statuses validated / seed-crash / unchecked / rejected).
2. `quick`: short run against the target, no unexplained crash.
3. `health`: the overlay mutation check. The harness must notice changes made to the function body, copy by copy; the kill rate is the score. A harness that never fails on any mutation is rejected as vacuous.

If a stage is not green the file is discarded. No stage reads a model output as a verdict.

### 3.3 Model input
Per function, only:
- the signature and the package-level types it mentions (type declarations, not bodies);
- the doc comment;
- the callers found in `_test.go` files of the same module (these show how the function is built and called, and are the main source for the `any` and fixture cases above);
- the template catalogue's attempt and why it failed, if any.

Not given: the function body, issue trackers, advisories, anything about known defects. This keeps the harness from being written to hit a defect already known.

### 3.4 What is stored for audit
Per attempt, in a directory next to the run report: the exact prompt, model name and version, parameters, the raw reply, the extracted file, the sha256 of each, the engine commit, the verdict of each stage with its log, tokens in and out, wall time, and the cost. Retries are kept, not overwritten. The accepted harness is stored by hash; a reviewer can replay the validation without the model.

### 3.5 Success, recall-benchmark style
A generated harness counts as a success only if all three hold, each checked by the engine:
1. it builds and `harness` validates it;
2. it passes `health` with a kill rate at or above a threshold set before the run (**guess**: the same threshold that hand-written harnesses reach; see the first experiment);
3. it catches a planted defect: a known panic, hang or wrong result inserted in a throwaway copy (the way `harness` plants a panic), and, where the target is in `bench/recall`, the historical defect at its vulnerable ref.

Reported per function as pass or fail with the reason, plus the totals. A harness that builds but fails 2 or 3 is a failure, not a partial result. This is the rule of `docs/antipatterns-ai-guided-fuzzing-techniques.md` section 8: a check is believed only after it fires on a real defect.

### 3.6 Cost per function
**Not measured.** Guess for planning only: one prompt of a few thousand tokens in, one file of 50 to 150 lines out, up to three attempts with the compiler error fed back. At a Sonnet-class price that is cents per function; plus the engine time for validation and `health` (seconds to a minute, known from the engine, not from this note). The first experiment records the real numbers per attempt (section 3.4) and replaces this paragraph.

### 3.7 Safety
Generated code is untrusted. It is never run in the engine process or on the developer machine outside the isolated zone. All builds and runs happen where the engine already runs a target's own tests: a throwaway copy of the module, no secrets in the environment, no network (`GOPROXY=off`, as in the measurement), resource limits, killed on timeout. The generator rejects files that import `os/exec`, `net`, `syscall` or `unsafe`, or touch paths outside the temp copy (a text check, not a security boundary: the isolation is the boundary). The model gets no tool access and no shell; it returns text. Third-party defects found this way go to the private findings flow only, never to public text.

## 4. Minimal first experiment

- **Functions (20), from the sample above:** 5 from the mechanical group that a template could also do (items 1, 4, 7, 8, 9 shapes), to see whether the model matches the template; 10 from the judgement group (3, 5, 6, 10 shapes: `any` keys, fixtures, bounds), which is where the model is the only option; 5 from the `other` and accessor group as a control, which should be rejected as not worth a harness. The exact 20 ids are picked from `functions.tsv` before the run and committed with the plan, so they cannot be chosen afterwards.
- **Model:** one Sonnet-class model, fixed version, temperature fixed, up to 3 attempts per function. A second, stronger model only on the functions that fail, as a separate arm, to see whether the model size matters.
- **Success:** at least 10 of the 20 produce a harness that builds, validates, passes `health` at or above the threshold and catches the planted defect; and none of the 5 controls is accepted as covering something it does not. Fewer than 6 of 20 means stop. These two limits are **guesses** set to make the result decisive, not derived from data; Andrei can move them before the run.
- **Output:** the audit records of 3.4 and a table per function (builds, validates, kill rate, planted defect caught, tokens, cost).

## 5. Measured and guessed

| statement | status |
|---|---|
| counts per library and per reason (section 1) | measured, reproducible with `ops/harness-gap/run.sh` |
| 63 of 67 covered symbols validated by `harness` | measured |
| the classifier's reason list is complete for these libraries | measured for four libraries only; cgo and io have no cases |
| split mechanical vs judgement (section 2) | read by hand on 10 functions; not counted over the 132 |
| share of the 132 a template catalogue would cover | guess |
| cost per function, attempts needed | guess |
| thresholds in 3.5 and 4 | guess |
| the model matches hand-written harnesses in `health` kill rate | unknown; this is what the experiment tests |
