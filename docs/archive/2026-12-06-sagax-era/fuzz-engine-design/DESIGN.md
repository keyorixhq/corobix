# Sagax: design

Status: design draft, 2026-11-06. Name is a working name (check pending, handled separately). Nothing is published; no repo exists yet.
Sagax is an open-source, AI-guided Go fuzzing and triage engine that a developer with no security training can run with one command.

Assumptions are marked **[A]**. Facts taken from our own tooling are marked **[ours]**; claims about public CVEs say whether they were verified.

---

## 0. One-paragraph pitch

Go ships a fuzzer (`go test -fuzz`), but nobody uses it because it takes a harness, a corpus, the right oracles, patience and security instincts. Sagax removes those five steps. It reads your Go module, picks the functions worth fuzzing, writes and validates harnesses, runs them with sensible limits, and turns crashes into: a minimal input, a plain-language explanation citing file and line, a regression test, "is it already fixed upstream?", and an honest rating (defect, possible vulnerability, by-design). AI helps where judgment is needed; deterministic code is in control everywhere else. It works with no AI at all.

What makes it different from "an LLM writes fuzz tests" (OSS-Fuzz-gen and similar):
1. Oracles beyond "it panicked" (cost growth, cgo boundary, version-differential, cross-implementation, round-trip), each proven by a planted-defect self-test shipped with the tool.
2. Triage is the product, not an afterthought: dedupe, minimize, replay on latest, classify with a visible rubric.
3. Honest about false positives, with a public recall benchmark.

---

## 1. Principles

1. **Zero friction beats power.** One static binary, one command, defaults decide. Every flag has a default that a beginner never needs to touch. If a feature needs a paragraph of setup, it is not in the MVP.
2. **Works with no AI.** Deterministic templates, deterministic triage, deterministic rubric. AI is an upgrade path (bring your own key, or a local model), never a requirement and never on by default.
3. **Plain language.** Output answers: what broke, where (file:line), how an attacker or a user could trigger it, how bad, what to do. Security jargon is expanded the first time.
4. **Honest.** Every finding carries a confidence and an "ways this could be a false positive" line. Negative results are printed ("12 functions fuzzed for 10 min, nothing found. That means X, not Y"). The tool never claims to prove absence of bugs.
5. **Deterministic core, advisory AI.** An AI-made harness must compile, run, and catch a planted defect before it is trusted. An AI explanation must cite file, line or stack frame, or it is dropped.
6. **Safe by default.** Generated code runs sandboxed, with no network, bounded CPU/memory/disk, in a throwaway copy of the project. Nothing leaves the machine unless configured.
7. **Private by default.** No telemetry. Findings stay on disk. Reports are generated locally. Disclosure is a human decision (Sagax prints a disclosure checklist, it never sends anything).
8. **Boring to adopt.** Runs in `go test`, in CI, in a GitHub Action, on a laptop. Output formats people already read (terminal, markdown, SARIF, JSON).

---

## 2. User journey: five commands

Target persona: a backend Go developer who has never fuzzed anything and has 10 minutes. **[A]** Go 1.22+ module on Linux or macOS.

### 2.1 `sagax init` (about 30 seconds)

```
$ cd ~/code/acme-api
$ sagax init
Sagax 0.1  (no AI configured: deterministic mode. Add one later with `sagax ai setup`.)

Scanning module github.com/acme/acme-api ... 214 packages, 3,912 functions.

Where bytes from the outside world enter your code (ranked by how risky they look):
  1. internal/importer.ParseCSV(r io.Reader) error            reads files users upload
  2. api/v1.decodeFilter(s string) (*Filter, error)          parses a query parameter
  3. internal/auth.VerifyToken(tok []byte) (*Claims, error)  parses a token and checks it
  4. pkg/mdx.Render(src []byte) ([]byte, error)              turns text into HTML
  5. internal/store.UnmarshalRecord(b []byte) (Record, error) decodes stored data
  ... and 9 more (see .sagax/targets.md)

I can fuzz 14 of these automatically. 3 need your help (complex input types): see .sagax/todo.md.

Wrote .sagax/config.yaml (6 lines) and 14 harnesses in .sagax/harness/. They compile and each caught a planted bug in a self-check (so they can see crashes).
Next: sagax run
```

What the init does: target discovery, harness generation, compile check, smoke run, planted-defect self-check, a small config. It touches only `.sagax/` (git-ignorable, with a suggested `.gitignore` line).

### 2.2 `sagax run` (default 10 minutes, shows live progress)

```
$ sagax run
Budget: 10 min on 4 of 8 cores (leaving 4 for you).  Sandbox: on.  Network: off.

[#######-----]  4m12s  14 targets   executions: 41M   new paths: 1,208
  ! internal/importer.ParseCSV     FOUND: panic (index out of range)        input: 17 bytes
  ! pkg/mdx.Render                 FOUND: cost grows 4x when input doubles  (quadratic, 6 KB input takes 2 s)
  . api/v1.decodeFilter            clean so far
  ...
Done in 10m00s. 2 findings, 12 targets clean. Run `sagax triage`.
```

### 2.3 `sagax triage`

```
$ sagax triage
Finding S-0001  internal/importer.ParseCSV  panic: index out of range [3] with length 3
  Reproduced 3/3.  Minimized input: 17 -> 9 bytes.   Same bug as another crash? No (1 distinct root cause).
  Already fixed upstream? n/a (your own code).
  Rating: DEFECT (crash on user-supplied file).  Confidence: high.
  Why this rating: the panic is reachable from an HTTP upload handler (api/v1/upload.go:88),
  and nothing recovers it; one request can crash the worker. Not memory-unsafe (Go bounds check).
  Could this be a false positive? Only if the importer is never fed untrusted files.
Finding S-0002  pkg/mdx.Render  superlinear cost
  Rating: DEFECT / possible denial of service.  Confidence: medium (see `sagax explain S-0002`).
  Reproduced 3/3.  Cost exponent 2.0 (doubling input quadruples allocations).
  Already fixed upstream? pkg/mdx is vendored at v0.4.1; v0.5.0 is newer. Replayed on v0.5.0: STILL FAILS.
```

### 2.4 `sagax explain S-0001`

```
S-0001: ParseCSV crashes on a short row

What happens: ParseCSV reads the header, then indexes row[3] for the "amount" column without checking
that the row has 4 fields. A row with fewer fields panics.
Where: internal/importer/csv.go:142 (row[colAmount]); called from importer.go:57, from api/v1/upload.go:88.
Who can trigger it: anyone who can upload a file to /v1/upload (auth required: yes, any user).
How bad: one bad file stops one request worker; if your server does not recover panics per request
it can stop the process. No data is exposed.
Fix: check len(row) > colAmount before indexing, return an error. Suggested patch: .sagax/S-0001.patch
Regression test: internal/importer/csv_sagax_test.go (written, currently fails, passes with the patch).
Minimal input: .sagax/S-0001.input (9 bytes, safe to share: it contains no secrets unless your own data did).
Disclosure: this is your own code, no one to notify. For a third-party library see `sagax disclose`.
```

### 2.5 `sagax ci`

```
$ sagax ci --time 3m --fail-on defect,vuln
Re-runs your saved corpus (always), then fuzzes 3 minutes on changed packages only.
Exit code 1 if a new finding appears. Writes sagax.sarif for GitHub code scanning.
```

GitHub Action: `uses: sagax-dev/sagax-action@v1` with `time: 3m` **[A]** (org name follows the name decision).

### 2.6 First 10 minutes, from the developer's view

Minute 0: `go install` or download one binary. Minute 1: `sagax init` ends with a ranked list of "places where outside data enters your code". Even if nothing is found, that list is useful. Minutes 2-12: `sagax run` shows progress and the first finding, usually within 2 minutes for any untested parser. Minute 12-15: `sagax triage` and `explain` give a patch and a test. Nothing requires reading about fuzzing. The 10-minute success rule in section 8 is measured on exactly this path.

---

## 3. Architecture

```
                 +----------------------------- sagax (single Go binary) -----------------------------+
 go module  -->  | discover -> harness gen -> validate -> select oracles -> run (sandbox) -> store       |
                 |                                                                    |                  |
                 |                         triage: dedupe -> minimize -> replay(pin/latest/head)         |
                 |                                   -> classify (rubric) -> explain -> test + patch    |
                 |                                   -> report (terminal / md / SARIF / JSON)            |
                 |                                                                                       |
                 |   optional: AI adapter (BYO key | local model)  used only at marked steps             |
                 +----------------------------------------------------------------------------------------+
```

### 3.1 Target discovery (deterministic)

Uses `golang.org/x/tools/go/packages` with types, plus SSA/call graph (`x/tools/go/callgraph`, RTA/VTA) for reachability **[ours: the reach.py/main.go reachability work, generalized]**.

Fuzzability by signature (each class has a template, section 3.2):
- `func(b []byte) ...`, `func(s string) ...`, `func(r io.Reader) ...`, `func(b []byte, n int)`-style with small scalars.
- `func(x T) ...` where T is a struct of fields drawn from the above: built from bytes via a deterministic decoder (`fuzz.Data` style, consuming bytes into fields).
- `func (r *T) Method(b []byte)` where T has a zero-value or a `New...()` constructor with no required arguments.
- Round-trip pairs: `Marshal/Unmarshal`, `Encode/Decode`, `Parse/String`, `Compress/Decompress` found by name and type matching.
- Sibling pairs: two exported functions in one package that accept the same input type and claim the same format (e.g. `Parse` and `ParseStrict`).

Risk ranking heuristics (transparent, each shown to the user as a short reason):
1. Input provenance: reachable from `http.Handler`, `grpc` handler, `os.Args`/`flag`, `os.ReadFile`, `net.Conn.Read`, `io.Reader` parameters of exported functions.
2. Name and package hints: `Parse`, `Decode`, `Unmarshal`, `Read`, `Load`, `Render`, `Verify`, `Validate`, `Extract`, `Unzip`.
3. Complexity: cyclomatic complexity, presence of slicing/indexing with computed offsets, loops over input-derived lengths, recursion, regexp compilation from data.
4. Dependencies: unsafe, cgo, reflection-heavy decoders.
5. Past bugs: if the function name matches a package in the public vulnerability database (GO-/GHSA IDs), boost it **[A]**.
Result: `.sagax/targets.md`, a ranked, human-readable list with reasons.

### 3.2 Harness generation

**Deterministic templates first.** A template library covers the signature classes above and emits standard Go fuzz targets (`func FuzzX(f *testing.F)`) in `.sagax/harness/<pkg>/`, so a developer can also run them with plain `go test -fuzz`. Properties:
- Seeds: from existing tests (`testdata/` files, byte/string literals in `_test.go` files, examples), deduped and size-capped.
- Constructors: zero-value, `New()`, or `NewX(defaults)` when argument-free.
- Panics are failures; errors are normal. Anything returning `error` is allowed to error.
- Standard guards: wall-clock budget per call, bounded allocation (the generalized `fuzzguard` **[ours]**), scaled under `-race`.

**AI-assisted harnesses for hard cases** (struct inputs with invariants, stateful APIs, constructors needing config):
1. The model gets: the function signature, its doc comment, 1-2 callers, existing tests, and the template skeleton. Never the whole repo.
2. It returns a harness body in a strict JSON contract (section 5).
3. The loop: compile (`go vet` + `go build`) -> smoke run (5 s, expect no crash on seeds) -> planted-defect self-check (section 3.3) -> accept or retry (max 3 tries, then write the target to `todo.md` with the reason). No harness is ever used unvalidated.

### 3.3 Planted-defect self-check for each generated harness **[ours: the discipline from cgofuzz and fuzz-corpus]**

For every harness Sagax checks "can this harness see a crash at all?" by injecting a fault into a **copy** of the target function (an `overlay` with a panic or an out-of-range index at the entry, via `go build -overlay`) and requiring the harness to report it in under N seconds from seeds. A harness that cannot see a trivially planted panic (for example because it swallows panics, or the input is never used) is rejected with the reason. This is the single feature that stops silently useless harnesses, the biggest hidden failure of generated fuzz tests. **[A]** works for non-generic, non-assembly functions; unsupported targets are marked "unchecked".

### 3.4 Oracle selector

An oracle is a check applied to each execution. The selector picks per target by signature and package facts:

| Condition | Oracle |
|---|---|
| always | panic, fatal error, timeout, bounded allocation |
| function has size-dependent cost | superlinear cost (section 4) |
| package imports `C` | cgo boundary pack |
| `Marshal/Unmarshal` pair | round-trip, idempotence |
| two parsers for one format | sibling differential |
| a newer version of the dependency exists | version-differential (opt-in) |
| external reference tool installed (xmllint, openssl, python) | cross-implementation (opt-in, config-only) |
| function writes files / dials | disk and network recorders |

Beginners get the first two rows by default and see "also available" hints for others.

### 3.5 Runner

Reuses the sizing logic of `run-wave.sh` **[ours]**: cores minus a reserve (default 50% of cores, minimum 1 left free), jobs = targets running at once, free-memory cap per job, time-box with a global budget split by risk weight (the reachability-weighted `budget.py` idea **[ours]**), rounds. Prints its sizing before starting, never silent. Uses Go's own coverage-guided engine (`go test -fuzz`) as the workhorse in the MVP **[A]**; a Sagax-controlled engine is out of scope for the MVP (section 7).

Each job runs in a **throwaway copy** of the module (`.sagax/work/<id>/`), with `GOFLAGS=-mod=mod` off, `GOWORK=off`, resource limits (section 7.5). A failing input is moved into Sagax's store immediately, never left in `testdata/fuzz` of the user's tree, to avoid committing secrets or exploit inputs by accident **[ours: the private-crasher rule, made a default]**.

### 3.6 Corpus store

`.sagax/corpus/<target>/` holds interesting inputs (kept across runs; deduped; capped by size; compressible). `.sagax/crashes/<id>/` holds the minimized input, the scrubbed log, the metadata. Corpus is the part the developer can commit to make `sagax ci` effective; crashes are not committed by default and the `.gitignore` line says so. Fuzz data stays inside `.sagax/`.

### 3.7 Triage pipeline (the core product)

1. **Scrub.** Output is scrubbed before anything is stored or shown: lines carrying input content (quoted literals, hex escapes, `[]byte(` conversions) are dropped, long lines truncated, only `package.Function` frame names and line numbers survive **[ours: fz_scrub.py, rewritten in Go]**. This makes it safe to paste a report into a bug tracker.
2. **Classify the failure** into a small closed vocabulary: `panic-index`, `panic-nil`, `panic-other`, `stack-overflow`, `out-of-memory`, `timeout`, `superlinear-cost`, `data-race`, `sanitizer`, `oracle-mismatch`, `build-failed`, `setup-failed` **[ours: fz_scrub.classify]**.
3. **Dedupe** by root cause: signature = (class, top 3 user frames, normalized message with numbers stripped). Two crashes with the same signature are one finding; different signatures with the same top frame are linked but separate.
4. **Reproduce** 3 times; flaky = not reproducible 3/3 (reported separately, lower priority).
5. **Minimize** with `go test -fuzz` minimization plus a delta-debugging pass (ddmin) under a time cap.
6. **Replay on newer code** ("already fixed?") **[ours: fz_latest.py]**: if the failing code is in a dependency, replay the minimized input on that dependency's latest release (and optionally default branch) in a temp copy. Verdict words: `both` (still fails), `pin-only` (fixed upstream: bump the version), `latest-only`, `no-repro`, `latest-error` (API change).
7. **Classify with the rubric** (3.8).
8. **Explain** (3.9), **generate a regression test** (3.10), **suggest a fix** (3.11).
9. **Report** (3.12).

### 3.8 Classification rubric (transparent, rule-based; AI may add a second opinion but the rule decides)

Output: `DEFECT`, `POSSIBLE VULNERABILITY`, `BY-DESIGN`, `NEEDS HUMAN`. Each rating prints the rule that fired.

| Question (answered by code or by the user) | Effect |
|---|---|
| Is the failing function reachable from untrusted input in this project (call graph from handlers/CLI/file readers)? | no -> `BY-DESIGN / unreachable` unless user marks otherwise |
| Failure class memory-unsafe (sanitizer, cgo, `unsafe`) or an oracle-mismatch on a security check (signature, auth, path)? | `POSSIBLE VULNERABILITY`, high attention |
| Crash class panic/timeout/out-of-memory reachable by a remote unauthenticated caller? | `POSSIBLE VULNERABILITY` (denial of service) |
| Same, but needs authentication or local access? | `DEFECT` |
| Function's doc comment says the input must be valid / "panics if" | `BY-DESIGN` |
| Library is a dependency, fixed in a newer release | `DEFECT (fixed upstream)`, action: upgrade |
| Output differs from a reference implementation in a spec-ambiguous place | `NEEDS HUMAN` |
Severity words are never CVSS numbers by default; Sagax gives "low / medium / high" with the sentence that justifies it. It always says "Sagax cannot decide exploitability for your deployment".

### 3.9 Explanation (AI-optional)

Deterministic base: a template fed by the facts (class, frames, file:line, reachability path, rule that fired). With AI on, a model rewrites the base into plain language. Constraint: every sentence that asserts something about the code carries a citation to a file:line or stack frame that Sagax verified exists; sentences without a verifiable citation are removed, and a "could be a false positive" line is mandatory.

### 3.10 Regression test generator (deterministic)

Writes a normal Go test that feeds the minimized input to the function and asserts no panic / bounded cost / expected oracle result, named `TestSagax_<ID>`, placed next to the code, with the input embedded as a Go literal in a `testdata` file. It must fail before the fix and pass after. Sagax checks it fails on the current code (otherwise it discards it).

### 3.11 Fix suggestion (AI-optional, human-reviewed)

For simple classes (index/nil/length checks), a deterministic suggestion ("check `len(row) > colAmount`"). With AI on, a patch is proposed, applied in a temp copy, and accepted only if the regression test passes and the project's tests pass. Always presented as a suggestion, never auto-applied.

### 3.12 Reports

Terminal (default), Markdown (`sagax report --md`), JSON (stable schema, versioned), and **SARIF 2.1.0** for GitHub code scanning (rule IDs per class, locations from verified frames, no input bytes). `sagax disclose` prints a checklist for third-party findings (check upstream security policy, private channel first, 90 days is a common norm, do not publish inputs for unfixed vulnerabilities) and generates a draft; it never sends anything.

---

## 4. Oracle catalogue

Status: **reuse** = exists in our tooling and is generalizable; **adapt** = needs work; **new** = does not exist yet.

| # | Oracle | What it catches | Source | Status | MVP? |
|---|---|---|---|---|---|
| 1 | panic / fatal error | crashes | go test fuzz | reuse | yes |
| 2 | timeout and bounded allocation | hangs, bombs | `fuzzguard` (FuzzGuard, FuzzAssertBoundedAllocation) [ours] | reuse (rewrite to avoid copy-paste modules) | yes |
| 3 | superlinear cost | quadratic/exponential behaviour via deterministic counters (Mallocs, TotalAlloc), doubling ratio, fitted exponent | `fuzzguard/cost` [ours] | reuse, with the lessons: skip schemas with refs, allocation counters miss non-allocating loops | yes |
| 4 | round-trip / idempotence | `Decode(Encode(x)) != x`, `Format(Format(x)) != Format(x)` | not built; common property tests | new (simple) | yes |
| 5 | network recorder | unexpected dials, amplification | `cost/net.go` [ours] | reuse | later |
| 6 | disk recorder | write amplification, files left | `cost/disk.go` [ours] | reuse | later |
| 7 | cgo: death classifier | abort/exit/segfault/sanitizer report as one word | `cgofuzz/death` [ours] | reuse | yes if cgo detected |
| 8 | cgo: sanitizer build recipes | ASan/UBSan/LSan/TSan setup, platform table | `cgofuzz/sancfg` [ours] | reuse (Linux needed for most) | yes |
| 9 | cgo: RSS, fd, thread leaks | C memory invisible to `MemStats` | `cgofuzz/rss` [ours] | reuse; false-positive floor (run-length) documented | later |
| 10 | cgo: size sweep, NUL differential, panic-through-C | boundary truncation, string cut | `cgofuzz/boundary` [ours] | reuse; NUL model must be written by hand | later |
| 11 | cgo: serial vs parallel | non-reentrant C state | `cgofuzz/conc` [ours] | reuse | later |
| 12 | cgo: signal-handler snapshot | handler replaced without SA_ONSTACK | `cgofuzz/sigcheck` [ours] | reuse | later |
| 13 | version-differential | silent behaviour change between pinned and latest | `vdiff` [ours] | adapt (generalize digest normalization; today hand-written probes per library) | later |
| 14 | cross-implementation | disagreement with an independent tool (libxml2, openssl, python reference) | `crossimpl` [ours] | adapt; tool availability varies; keep as plugin | later |
| 15 | sibling differential | two entry points of one library disagree | sibling harnesses [ours] | adapt (needs candidate-pair discovery, section 3.1) | later |
| 16 | structure-aware generators | valid-looking input of a grammar (XML, JSON, SAML) | wrapping-fuzz idea [ours] | new per format; ship a few | later |
| 17 | reachability weighting | where to spend time | `reach` + `budget.py` [ours] | adapt (our experiment passed 2 of 3 rules; used as a heuristic, never as a verdict) | yes (as ranking) |
| 18 | surviving-mutant fuzzing | test gaps in the project's own tests | keyorix mutant tooling [ours] | later / separate tool | no |

What is new and not in any of our code: discovery by signature, the template library, the overlay-based planted-defect self-check, the Go triage core (our scrub/classify/intake is Python), the rubric, the explain/test/patch generators, SARIF output, the sandbox, and the AI adapter.

---

## 5. The AI layer

### 5.1 Where a model is used (all optional)

| Step | Model's job | Deterministic guard |
|---|---|---|
| Harness for hard signatures | write the body of a harness | compile -> smoke run -> planted-defect self-check; 3 tries |
| Seeds | suggest realistic seed inputs (a sample CSV, a JWT, a PDF header) | seeds must run without crash on the unmodified function; byte-capped |
| Explanation | rewrite facts into plain language | each assertion needs a verified citation; mandatory false-positive line |
| Classification second opinion | argue for/against the rubric result | the rubric result stays; disagreement is shown, not applied |
| Fix suggestion | draft a patch | regression test must pass, project tests must pass |
| Triage dedupe tie-break | judge "same root cause?" when signatures differ but frames overlap | only merges, never hides: merged findings remain listed under the parent |
Never used for: deciding whether to run something, executing commands, reading secrets, sending reports, or any step that has no machine check.

### 5.2 IO contract (strict JSON, versioned)

Every call has a JSON schema for input and output. Example harness request: `{task:"harness", signature, doc, callers[], existing_tests[], template_id, constraints{no_network:true, max_lines:80}}`. Response: `{harness_go: string, seeds: [bytes-as-base64], rationale: string}`. Anything that fails to parse or violates a constraint (imports outside an allow-list, `os/exec`, `net`, file writes outside a temp dir) is rejected without a retry that echoes the bad output back into the prompt (to avoid prompt-injection loops from code comments). Source code sent to a model is treated as **untrusted data**: comments and strings in the target can contain instructions; the prompt says so and the output is validated mechanically.

### 5.3 Hallucination guards

1. No harness is used unless it compiles, runs, and passes the self-check.
2. No explanation sentence about code is kept without a citation Sagax can resolve (file exists, line in range, symbol is on that line).
3. Fix patches are applied to a copy, must pass the new regression test and the existing test suite (or a stated subset), and are labeled "suggestion".
4. Confidence is computed by code (reproducibility, reachability evidence, rubric clarity), not by asking the model how sure it is.

### 5.4 Cost control

A per-run budget (default: 0 tokens; with AI on, 200k input / 40k output **[A]**). Prompts are small by design (signature + doc + 2 callers). Results are cached by content hash. `sagax ai estimate` prints expected cost before a run. Hard stop at the budget; Sagax then continues deterministically.

### 5.5 Offline and local-model mode

Any OpenAI-compatible endpoint (`http://localhost:11434/v1` for Ollama, llama.cpp server, vLLM) or a hosted API with the user's key. The config has `ai.endpoint`, `ai.model`, `ai.key_env`. Quality varies: Sagax ships a small `sagax ai selftest` that runs the harness-generation task on three known signatures and prints pass/fail, so a user can see if their local model is good enough. In air-gapped mode only local endpoints are accepted (non-loopback hosts refused unless `ai.allow_remote: true`).

### 5.6 Data-leak stance

Default is **no AI and no network**. If AI is configured, Sagax prints exactly what class of data goes out ("function signatures, doc comments, up to 2 call sites, test names; no secrets files, no .env, no go.sum, no git history") before the first call and asks once. A deny-list (`.env`, `*.pem`, `*.key`, `secrets*`, `.git`, files matching high-entropy-string heuristics) is never read into a prompt. Findings and crash inputs are never sent to a model unless the user passes `--ai-include-inputs`. **[A]** a secret scanner pass (regex + entropy) runs over prompt text before sending.

---

## 6. Credibility system

A tool that finds bugs gets believed only if it can show it also finds known ones and does not cry wolf.

### 6.1 Planted-defect self-tests shipped with the tool **[ours: the cgofuzz badlib approach]**

`sagax selftest` builds a small module with N planted bugs (index panic, nil deref, stack overflow, quadratic cost, memory bomb, round-trip break, plus a cgo overflow when a C toolchain exists) and their fixed twins, runs the pipeline, and prints a catch matrix: caught / missed / false positive. CI for Sagax itself requires: every planted bug caught, every twin quiet. Users can run the same command to prove their installation works.

### 6.2 Pre-registered success rules **[ours]**

Every Sagax milestone has a rule written before the first run and committed; results, including "did not pay off", are published in `docs/results/`. This is also a talk asset (section 8.4).

### 6.3 Public recall benchmark of known-bug Go libraries

Goal: measure how many known bugs Sagax re-finds with zero hand-written harnesses within 10 minutes per target. Method: pin the library at the vulnerable version, run `sagax init && sagax run`, count whether the known symptom appears.

Candidates. "ID verified" means the advisory ID exists and matches the library, confirmed from public search results on 2026-11-06 (titles only). The *reproducibility by fuzzing* and exact vulnerable-version boundaries are **unverified** and must be checked before anything is published. Entries from memory are marked.

| Library | Advisory | Class | ID verified? | Notes |
|---|---|---|---|---|
| gopkg.in/yaml.v3 | CVE-2022-28948 / GO-2022-0603 / GHSA-hp87-p4gw-j4gq | panic on malformed input | yes (search results) | likely trivially found; good smoke benchmark |
| gopkg.in/yaml.v2 | CVE-2022-3064 / GO-2022-0956 | excessive CPU/memory on crafted YAML | yes (search results) | tests the cost oracles |
| github.com/go-jose/go-jose (v3/v4) | CVE-2025-27144 / GHSA-c6gw-w398-hv78 | memory consumption in parsing | yes (search results) | cost oracle benchmark |
| golang.org/x/crypto/ssh | CVE-2020-9283 / GO-2020-0012 | panic during signature verification with crafted key | yes (search results) | needs a structure-aware harness; good AI-harness test |
| golang.org/x/net/html | CVE-2023-3978 (from memory) | text node escaping; **not a crash** so out of scope | unverified | do not use for crash benchmark |
| golang.org/x/net/http2 hpack | CVE-2022-41723 (from memory) | quadratic decoding | unverified | cost oracle |
| github.com/digitorus/pkcs7 | CVE-2026-45447 (cited in our own fuzzguard header) | unbounded allocation | check public status first | **[ours]**; confirm the advisory is public before using it |
Rules: only pin versions whose advisory lists the fixed version; keep a table of "found / not found / why not". Misses are published (they drive the roadmap).

### 6.4 Honest limits page

`docs/limits.md`: what fuzzing cannot find (logic bugs without an oracle, authorization, races needing timing, bugs requiring deep state), what the rubric cannot know (deployment), what the AI cannot do.

---

## 7. MVP scope, layout, license, safety

### 7.1 MVP cut line (4-6 weeks)

IN:
- `init`, `run`, `triage`, `explain`, `ci`, `selftest`; terminal + Markdown + JSON + SARIF output.
- Discovery by signature + risk ranking (no call-graph reachability beyond "exported function in a package that imports net/http, os, io" in v0.1 **[A]**; the call graph arrives in v0.2).
- Deterministic template harnesses for `[]byte`, `string`, `io.Reader`, and struct-from-bytes.
- Oracles: panic, timeout, bounded allocation, superlinear cost, round-trip, plus the cgo `death` classifier and sanitizer recipes when cgo is present.
- Triage: scrub, classify, dedupe, reproduce, minimize, replay on latest, rubric, regression test generator, deterministic explanation.
- Runner with sizing and time-box; local sandbox (section 7.5).
- AI adapter limited to: AI-assisted harness for hard signatures (with the full validation loop) and explanation rewriting. BYO key or local endpoint.
- Planted-defect selftest and the recall benchmark on 4 libraries.

OUT (later): our own fuzzing engine, structure-aware generators, version-differential and cross-implementation oracles as first-class (available as documented plugins), surviving-mutant mode, network/disk recorders by default, stateful API fuzzing, multi-module monorepo wizardry, Windows, a web UI, patch auto-apply, a hosted service.

### 7.2 Repository layout (Go, single module)

```
sagax/
  cmd/sagax/                 CLI (cobra-free if possible: stdlib flag + small subcommand router)
  internal/discover/         go/packages scan, signature classes, risk ranking
  internal/harness/          template library + AI-assisted generation + validation loop
  internal/oracle/           panic, cost, roundtrip, death(cgo), sancfg, plugins interface
  internal/run/              sizing, scheduling, sandbox launch, budgets
  internal/store/            corpus + crash store, layout, gc
  internal/triage/           scrub, classify, dedupe, minimize, replay, rubric
  internal/explain/          deterministic templates + AI rewrite with citation checks
  internal/report/           terminal, markdown, json, sarif
  internal/ai/               adapter (OpenAI-compatible), budgets, redaction, cache
  internal/selftest/         planted defects and twins (incl. optional cgo)
  docs/                      README, limits, rubric, results/ (pre-registered), benchmark/
  action/                    GitHub Action (composite)
```
The dependency set stays small **[A]**: `x/tools`, `x/mod`; no heavyweight frameworks.

### 7.3 License

Apache-2.0. Reasons: explicit patent grant (matters to companies adopting a security tool), widely accepted by enterprise legal teams and the CNCF/Go ecosystem, compatible with contributions under DCO. MIT is simpler but offers no patent grant; AGPL/BSL would harm adoption, which is the main goal. Note: Keyorix's competitors cite HashiCorp's BSL change as a trust issue, so an unambiguous permissive license also fits the founder's positioning.

### 7.4 Telemetry and distribution

No telemetry, no phone-home, no automatic update check by default. A `sagax version --check` is explicit. Distribution: `go install`, release binaries (linux/darwin, amd64/arm64) with checksums and signatures, a Homebrew tap later, a GitHub Action, and a container image for CI.

### 7.5 Safety: the tool runs generated code

- Each job runs in a throwaway copy, as the current user with: CPU/memory/disk/time limits (`ulimit`/cgroups on Linux; `setrlimit` and process-group kills on macOS), a per-job temp dir as `TMPDIR` and `HOME`, and `GOFLAGS`/`GOPROXY=off` after dependencies are vendored once.
- **Network off by default**: Linux via `unshare -n` / network namespace when available, otherwise a recording dialer in-process plus a clear warning that the guarantee is weaker; macOS via sandbox-exec profile **[A]** (deprecated but functional; verify).
- Optional stronger sandbox: run inside a container (`--sandbox container`) when Docker/Podman is present.
- Generated harness code is restricted by an import allow-list and reviewed by a static check (no `os/exec`, `net`, `syscall`, `unsafe` unless target requires it).
- Crash inputs are inert data; Sagax never executes them outside the sandbox.
- Dependencies of the target are built with the user's `go.sum` (no silent upgrades); version-differential and replay-on-latest are the only operations that fetch newer code, are opt-in per run, and show what they will download.

---

## 8. Plan, success rule, risks, talk

### 8.1 Milestones (one person plus AI assistance; hours are focused engineering time) **[A]**

| Week | Milestone | Exit criterion | Effort |
|---|---|---|---|
| 1 | Skeleton + discovery + risk ranking + `init` output; templates for `[]byte`/`string`/`io.Reader` | `sagax init` on 5 public modules lists sensible targets and generates compiling harnesses | ~30 h |
| 2 | Runner (sizing, budgets, sandbox v1), corpus/crash store, oracles 1-4, `run` UI | 10-minute run on a sample module finds a planted panic and a planted quadratic | ~30 h |
| 3 | Triage core in Go: scrub, classify, dedupe, reproduce, minimize; regression test generator; `triage`, `explain` (deterministic) | selftest catch matrix green, twins quiet | ~35 h |
| 4 | Replay on latest, rubric, SARIF/MD/JSON, `ci`, GitHub Action, cgo death classifier + sanitizer recipes | CI run on a sample repo produces SARIF visible in code scanning | ~30 h |
| 5 | AI adapter (BYO/local), AI-assisted harness loop with self-check, explanation rewriting with citation check, `ai selftest` | local model passes 2 of 3 harness tasks; hallucinated citation gets dropped in a test | ~30 h |
| 6 | Benchmark on 10 libraries + 4 known CVEs, docs (README, limits, rubric), results page, polish, release candidate | pre-registered success rule evaluated and published | ~30 h |
Total ~185 h. At the recommended cap of 20% of a week (about 8 h/week) this is far more than 6 calendar weeks; see section 9 for how to size honestly.

### 8.2 Pre-registered MVP success rule (to be committed before the first benchmark run)

Success requires all of:
1. **Time to first meaningful run.** On 10 popular Go libraries (chosen before the run from a fixed list, e.g. top parsers/encoders by import count; list committed in advance), `sagax init` + `sagax run` produce at least one running, validated harness in under 10 minutes wall clock, with no manual edits, for **at least 7 of 10**.
2. **Recall.** On the benchmark with 4 verified CVEs/GHSAs (section 6.3), Sagax re-finds the known symptom within 10 minutes per target for **at least 2 of 4** (zero hand-written harnesses; AI-assisted allowed only if recorded).
3. **Precision.** Zero false positives on the planted-defect twins and no more than 1 unexplained finding per 10 clean library runs after triage.
4. **Self-test.** All planted defects caught, all twins quiet, on Linux and macOS.
If any rule fails, record "did not pay off", with numbers, and decide to fix or stop.

### 8.3 Risks and what could make it not worth building

| Risk | Impact | Mitigation |
|---|---|---|
| **Biggest technical risk: automatic harness quality.** Generated harnesses compile but test nothing (swallowed errors, constructors with default config, unreachable code paths); users see "clean" and trust it | credibility loss | planted-defect self-check per harness; honest "clean means X not Y"; coverage summary per target |
| Go's own fuzz engine is slow/limited (no persistent mode, restarts) | weak finding rate | accept in MVP; measure; custom engine is v2 |
| Crowded space: OSS-Fuzz, go-fuzz, Atheris, FuzzTest, "AI writes fuzz tests" tools (OSS-Fuzz-gen) | no differentiation | triage + oracles + honesty + onboarding friction are the wedge; verify the competitor list before launch [A: not researched in this doc] |
| False positives from the rubric/reachability | trust loss | rule-based, visible reasons, `NEEDS HUMAN` as a valid answer |
| Sandbox gaps on macOS | safety | document honestly; container mode; no network guarantees only where real |
| Maintenance burden for a solo founder | time sink vs company | scope cap (section 9), small dependency set, public roadmap, say no |
| Disclosure responsibilities (finding bugs in others' libraries) | legal/ethical | `disclose` checklist, never auto-send, follow each project's security policy |
| Positioning: a security tool by a secrets-management startup | confusion | position as a community project by the Keyorix founder; keep corpus private |
Not worth building if: the 10-minute rule fails on most libraries after two iterations (then ship only the cgo and triage libraries as packages), or if time spent starts to displace the customer-conversation priority.

### 8.4 Talk outline (CFP-ready, 25-30 min)

Title idea: "Why nobody fuzzes their Go code, and what happens when you remove every excuse."
1. The gap (3 min): Go has a built-in fuzzer; how few projects use it; the five hidden steps.
2. What fuzzing misses (5 min): the oracle problem. Real examples from our own work: a quadratic bug found by cost growth, not a crash; a disagreement between two entry points of one library; cgo blind spots (each with a planted bug in `badlib`).
3. Zero-friction design (5 min): live demo of the five commands on a stranger's module.
4. Triage is the product (5 min): scrub, dedupe, "already fixed upstream?", the rubric; the funny stat: how many findings were already fixed.
5. Making an AI tool trustworthy (5 min): hallucination guards, the planted-defect self-check, pre-registration, publishing "did not pay off" results.
6. Results and honest limits (3 min): benchmark numbers, misses, what it cannot do.
7. How to adopt (2 min): GitHub Action one-liner.
Reuse: the Keyorix fuzzing story (the many bugs per week metrics belong to the other talks).

---

## 9. Open decisions for the founder

1. **Name.** "Sagax" is pending the name check (trademarks, GitHub org/handle, `sagax` on package registries, domain, clash with existing security tools). Decide a fallback before announcing.
2. **Publication timing.** Options: (a) publish an early README and the selftest results now to start building a reputation; (b) wait until the MVP passes its rule. Recommendation: **publish the design and the cgofuzz toolkit first as the first release** (separate small module that Sagax later imports), then Sagax after week 4. This gives talk and blog material with little extra work. Decide whether the cgofuzz repo becomes `sagax/cgo` or stays standalone.
3. **Relation to Keyorix and the time cap.** The company's priority list is: ~10 customer conversations first, PostgreSQL backend, cofounder search, conferences. Sagax directly serves the conference/credibility and job-search motivations, and indirectly Keyorix's security story, but it is not revenue. Recommendation: **a hard cap of about 20% of weekly working time (roughly one day)**, a monthly review against a single question ("did customer conversations suffer?"), and a stop rule: if the MVP rule fails twice, stop and ship only the libraries. At 20% the 185 h estimate implies about 5-6 months, not 6 weeks; either cut the MVP further (drop AI in v0.1: ship deterministic mode first, which removes about 30 h) or accept a longer calendar. Be explicit about which.
4. **What stays out of Sagax.** The private fuzz corpus, undisclosed findings and the registry stay in the Keyorix repos. Only generalized code ideas move (this document lists them). Confirm.
5. **Contribution model and governance.** DCO or CLA; who may merge; code of conduct; security policy for Sagax itself (it runs generated code, so a vulnerability report path is needed before launch).
6. **Who is the user in the first year?** The doc assumes application developers. If the real early adopters are library maintainers, the benchmark and `disclose` workflow become the main features and the "plain-language for beginners" work moves down the list. Decide before week 1.

---

## Appendix A: what was reused conceptually from our private tooling

Only generalized ideas; no findings, inputs, registry records or private text were read into this design.
- `cgofuzz`: death classifier, sanitizer recipes with a support table, boundary and concurrency oracles, planted-bug library and twin discipline, pre-registration docs.
- `fuzzguard` and `fuzzguard/cost`: wall-clock and bounded-allocation guards; deterministic superlinear-cost, network and disk recorders.
- `run-wave.sh`: sizing from cores/memory with a reserve, time-box, rounds, `--target pin|latest|head` with a throwaway copy of the harness.
- `registry/fz_scrub.py`, `fz_intake.py`, `fz_latest.py`: scrubbing of output, closed vocabulary of failure classes, replay verdict words (`both`, `pin-only`, `latest-only`, `no-repro`, `latest-error`).
- `vdiff`, `crossimpl`: version-differential and cross-implementation ideas, kept as optional plugins.
- `reach`/`budget.py`: reachability weighting as a ranking heuristic (our own experiment passed 2 of 3 pre-registered rules; treated as a heuristic).

## Appendix B: assumptions list

1. Go 1.22+ module, Linux or macOS, user can install a binary.
2. Go's coverage-guided engine is acceptable as the MVP workhorse.
3. `go build -overlay` supports the planted-defect self-check for most non-generic functions.
4. macOS network isolation via `sandbox-exec` remains usable (deprecated); otherwise weaker guarantees with a warning.
5. Token budgets and the 10-minute figures are estimates to be measured.
6. Competitor landscape (OSS-Fuzz-gen and others) is not researched here and must be checked before any public comparison.
7. Public CVE/GHSA IDs in 6.3 were confirmed to exist by search results on 2026-11-06; vulnerable-version ranges and fuzz-reproducibility are unverified.
8. Name, org handle and domain availability are unverified.
