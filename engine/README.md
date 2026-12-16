# engine/: crbx-fz stage tools

**Status: early development.** Only the first `discover` step is published so far (corobix#71, 2026-12-07); the other steps arrive together with the first release.

Go module `github.com/keyorixhq/corobix/engine`. It adds the steps that come
before and after the shell runner (`fuzz-runner.sh`): finding what is worth
fuzzing, building and checking the harness, judging what the run found. It is
not a second runner: it keeps no state of its own, writes nothing into the
module it looks at, and every stage prints text or `--json` on stdout. Results
belong in the corobix registry, not in a store of this module.

Origin: the discovery and harness ideas of the earlier `sagax-fuzz` prototype
(its pre-registered success rule was not met on the first run; see
`bench/recall/` for the benchmark we keep).

## Stages

| stage | state |
|---|---|
| `crbx-fz discover` | here: ranked list of functions to fuzz, each with its reasons; near misses with the reason they cannot be driven |
| `crbx-fz harness` | here: writes fuzz harnesses under `DIR/.crbx-fz/harness` (run it on a throwaway checkout, they must live in the module to reach internal packages) and checks each one: it compiles, its seeds run clean, and a planted panic in the target (swapped in with `go test -overlay`) is seen. Status per target: validated, seed-crash, unchecked, rejected (with the reason, never a silent skip). Exit 1 if any harness was rejected |
| generator reach | parameters it can fill beyond bytes and strings: a struct of the module built by its constructor (numbers, flags, bools as arguments), an interface satisfied by a concrete type of the module (not one embedding `Leaf`), a named integer type from 32 bits, an interface that only a constructor of its package builds (`language.NewMatcher(tags)`; a slice argument is filled from ready-made values of its element type, such as `language.English`), a pointer the function replaces when nil, an `interface{}` struct field, the exported number fields of an options receiver, and a scalar-only function whose returned value has a method that takes the input (`UTF16(e, b).NewDecoder().Bytes(in)`). With these all 20 targets of the recall benchmark have a fuzzable entry point (was 7), and 34 of the 35 entry-point symbols the benchmark names are fuzzable (the one left, `xpath.Expr.Evaluate`, takes a navigator that exists only in test code of its module) |
| `crbx-fz targets --conf PATH [--budget PATH] [--json]` | here: lists the target sections of a `fuzz.conf` (format below). Reads the file only; nothing in it is run. Unknown keys and sections are warnings; a malformed section is reported with its line number (exit 2) |
| `crbx-fz entries --dir DIR [--json]` | here: counts and lists keyorix oracle-health entries (see [Oracle-health entries](#oracle-health-entries-keyorix-entriesd)). Reads the files only; nothing in them is run. Exit 2 with every broken entry, and then nothing is listed |
| `crbx-fz parity --bash-results DIR --entries FILE [--allow FILE]` | parity gate of ENG-RIG-3: compares the bash oracle-health result with the engine's `plant` results in the unified vocabulary; reads two files, runs nothing. Exit 1 on a difference not on the allowlist, 2 on bad input. See `docs/runbooks/parity-run.md` |
| `crbx-fz selftest` | embedded module with 9 planted bugs and 9 correct controls: every bug must be reported with the right class, every control must stay quiet; plus a 4-second check that fuzzing really gets coverage feedback (many executions with zero new interesting inputs means the fuzzer hunts blind). Exit 1 otherwise |
| `crbx-fz check [--seeds] [DIR]` | for hand-written harnesses: every `FuzzXxx` needs `TestPositiveControl_Xxx` or `TestXxx_PoC_*` in its package (syntax-tree check, per directory; hidden dirs, `testdata`, `vendor` skipped). Exit 1 if one is missing. `--seeds` also runs each target's starting inputs once (it runs the code) and reports those that already fail, saying whether the harness or the code under test is at fault. Generated harnesses are proven by `harness` instead; its `seed-crash` status now carries the same cause (`timeout`, `harness`, `target`) |
| `crbx-fz discover`, siblings | besides single functions and encode/decode pairs, discover offers **sibling pairs**: two exported functions whose names differ only by a `Bytes` or `String` suffix (`Parse`, `ParseString`), each taking one data parameter and returning identical types. The harness gives both the same input and fails when one accepts and the other rejects, or when the values differ (class `sibling-mismatch`, rated NEEDS HUMAN: one of the two is wrong unless the difference is documented). The match is narrow on purpose (one data parameter, identical results, no generics or variadics); the error text is not compared |
| `crbx-fz quick --asan` | cgo: a target of a package that uses cgo (`cgo` in `--json`, listed in the text output) is fuzzed by Go's fuzzer, which sees only the Go side; a memory error in C corrupts memory or kills the process unseen. `--asan` builds those targets with `go test -asan` (Linux amd64, arm64 or loong64 with gcc or clang; elsewhere `quick` refuses with the reason, it does not fall back silently), replays the saved input with the same build and reports `c-sanitizer` (ASan, LSan, MSan, TSan reports, UBSan lines) or `c-fault` (a fatal signal with a cgo call on the stack and no Go panic), both rated POSSIBLE VULNERABILITY. Leak reports at exit are switched off unless `ASAN_OPTIONS` is set. The other C-side oracles (`death`, `rss`, `boundary`, `conc`, `sigcheck`) live in `cgo/` and are not driven by the engine yet |
| `crbx-fz health --target ID` | does the harness of one target notice a bug in it? Changes the target function a little through `go test -overlay` (a comparison shifted by one or flipped, a condition negated), fuzzes the harness against each changed copy (`--time`, default 5s; `--max`, default 20 copies spread over the function) and reports how many it caught. Survivors are listed, each with a `reach`: `reached` (the harness's seeds execute the changed line and nothing failed: look at the oracle), `not-reached` (no seed executes it: look at the harness's inputs) or `unknown` (coverage could not say: the seed run failed, the harness has no seed, or Go keeps no coverage block for the place, as for the expression of a `case`). Counts are `survived_reached`, `survived_not_reached`, `survived_reach_unknown` in `--json`. Each survivor also has a `survivor_class` (and, when `equivalent`, `equivalent_by`) in `--json`, and a `{class}` after its reach in the text; a line `survivor classes: ...` and the counts `survived_equivalent`, `survived_reachable_unobserved`, `survived_class_not_reached`, `survived_unclassified` (they sum to `survived`) give the totals, so only `reachable-unobserved` needs a read of the oracle. Classes: `equivalent` (the change provably cannot alter behaviour: its token stream equals the original's, or it sits in an `if` branch the type checker proves dead by a constant condition, or it compares two constants and the changed operator keeps the value, or it follows a `return` in its statement list in a package with no `goto`), `reachable-unobserved` (the seeds execute the place and nothing failed), `not-reached` (no seed executes it), `unclassified` (not provable and coverage could not say). `equivalent` is conservative and undecidable in general: it is never decided by a heuristic, and a survivor that is not provably equivalent is simply not labelled so (it may well be equivalent: e.g. `x >= 0` -> `x > 0` for a value that is never 0 is not claimed). The proofs use the type checker on the package without its imports and with the host's build constraints; a constant that depends on another build tag or an imported package is not seen. A proved-equivalent survivor wins over its reach. Neither reach nor class says an oracle exists that could see the difference Reach is measured with `go test -coverprofile` over the seeds only (`f.Add` and `testdata/fuzz`), before any changed copy: Go refuses `-coverprofile` with `-fuzz`, so a `not-reached` line may still have been run by the fuzzer. Before any changed copy the harness is run on the unchanged code (a control); if it fails or does not build there, the report says `CONTROL FAILED`, no copy is run and the exit status is 1 (`--no-control` skips this). `--jobs N` (1..16, default 1) runs up to N changed copies at once, each in a private copy of the harness directory (`<dir>-j<slot>`, removed at the end); `--parallel` sets the fuzz workers of each (default 2 with one job, else CPUs / jobs; an explicit value wins, with a warning when jobs x parallel exceeds the CPUs); the report order does not depend on N. `quick` takes the same two flags and fuzzes up to N targets at once When a copy is caught, Go saves the failing input under `testdata/fuzz` of the harness; `health` removes it when that copy is finished, so no copy is caught by another copy's input. Only files that were not there before the copies ran are removed, also on Ctrl-C or SIGTERM (the current copy is waited for first; a second signal or SIGKILL ends at once and can leave the file). Go's fuzz cache in `GOCACHE` is not reset between copies. The same change twice is one copy (negating a whole `if a == b` is its flip). Only the function itself is changed, not what it calls, unless `--callees`, which also changes the functions of the same package that the target calls directly (one level; for a thin wrapper with no condition of its own). Pairs are refused. `--harness PKGDIR [--fuzz-func NAME]` measures a hand-written harness (a package under DIR, e.g. one a person or an AI wrote) instead of the generated one; nothing is generated or validated then, the target only says which function is changed. It does not replace `harness`'s planted-defect check, which proves the harness reaches the function at all | Run metrics: see below.
| `crbx-fz plant --lib DIR --defects DIR --harness DIR [--fuzztime 60s] [--out DIR] --isolated` | does a harness find real bugs? `--lib` is a clean library copy (module root), `--defects` holds `defects.tsv` (tab-separated, header with `id`, `target`, `lib`, `difficulty`) and `patches/<id>.patch` (`patch -p1`), `--harness` holds plain Go packages `aiharness*`, copied to the root of each library copy. First the control: the harness on the clean library. Then, per defect: `go test` (tests and seeds; failure = `killed-by-seeds`), then each fuzz function for `--fuzztime` (`killed-by-fuzz`), else `survived`; a patch that does not apply, a build or setup failure or no fuzz function is `harness-error`, never `survived`. A harness that fails on the clean library makes every defect invalid; invalid ones are listed and not counted in the `K/N` summary. Writes `results.tsv`, `controls.tsv` and `logs/` under `--out`. Only rows whose `lib` equals the base name of `--lib` run (`--name` overrides; `--gen` sets the label of the gen column). `--fuzztime 0` runs the seeds only. **It runs untrusted code: it refuses to start without `--isolated`; use it only in an isolated zone (no secrets, no network). `logs/` and `w/` may contain crash inputs.** Exit 0 run completed, 1 the control failed, 2 could not run. Needs the `patch` tool. Every run starts from an empty fuzz cache (a private `GOCACHE` under `--out`), so results do not depend on the order of defects; `--carry-cache` uses the caller's `GOCACHE` for all runs instead and is order dependent. `--mode seeds`, `--entries`, `--heavy`, `--require-env`, `--generic-markers-exempt`, `--strict`: see "Plant seeds mode and entries" below. A defect whose run ends in `harness-error` is rerun once on a fresh copy; the final outcome is the second one and `results.tsv` (columns `rerun`, `first`) keeps the first. The harness runs with an allow-listed environment (PATH, HOME = empty dir under `--out`, GOCACHE, GOMODCACHE, GOFLAGS, GOTOOLCHAIN, GOMAXPROCS, GOWORK, GOPROXY, PWD, LANG, TMPDIR), never tokens, proxy settings or `SSH_AUTH_SOCK` |
| `crbx-fz sast ingest --sarif FILE --module DIR [--candidates FILE] [--json]`, `crbx-fz sast compare --sarif FILE --defects DIR [--module DIR] [--window N] [--json]` | SAST (gosec, Semgrep, CodeQL: anything that writes SARIF 2.1.0) as a candidate source for triage, measured against planted defects. `ingest` reads the SARIF (package `sast`; tool, rule id, level, module-relative file, line range, one-line message; never source bytes, snippets are not read), prints counts by tool, rule and level and, with `--candidates FILE` (a new file), writes triage candidates as JSON: class `unclassified`, rating NEEDS HUMAN, one frame (rule, file, line), signature with the file; triage itself is not changed. Line numbers written as strings (gosec) are read; absolute locations inside `--module` are made relative, outside it, `..`, remote or non-file URIs refuse the file (exit 2, the diagnostic names tool, result, rule and file). `compare` takes each `patches/<id>.patch` of a plant defects directory, computes the changed line ranges in the patched file (added lines; a deleted-only hunk is the line standing where the lines were) and prints `SEEN` (a finding of that file overlaps a range, widened by `--window N` lines, default 0) or `NOT-SEEN` per defect and `seen N of M`: which defects SAST sees and which only fuzzing sees (compare with `plant`'s kill rate). Absolute locations in the SARIF need `--module`. Both commands only read. `ingest --run --tool gosec\|semgrep` first runs the scanner (off by default; allow-listed environment, `GOPROXY=off`, 10-minute `--timeout`, output to the new file `--sarif`; semgrep needs a local `--semgrep-config`; nothing is installed, no network by crbx-fz). Seen means line overlap only, not that the finding is about the defect. See `INVARIANTS.d/sast-findings-are-data.md` |
| `crbx-fz sast-import [--module DIR] [--findings DIR] [--json\|--tsv] FILE.sarif` | parses a SARIF file and prints the normalised candidates (mark `sast:<tool>:<rule>`, level, file, line range, enclosing function) and counts; repeated results collapsed; a candidate at the place of a finding record in `--findings` is flagged `duplicate_of_fuzz`, not dropped. Read only, no message text printed. Design: `docs/design/2026-12-16-sast-candidate-source.md` |
| `crbx-fz record --out DIR [--interval 5s] [--price-per-hour EUR] -- CMD ARGS...` | runs a command and records the run: see [Run telemetry](#run-telemetry). `record report DIR` prints it as Markdown |
| `crbx-fz finding review --by NAME --reach R --oracle O FILE` | a person's pre-report checks stored in the record: who reaches the code by default, documented options consulted, oracle fired for the intended reason. Optional; the reportable gate does not depend on it |
| `crbx-fz quick` | one command for a project with nothing set up: discover, harness, fuzz each target briefly (`--time`, default 20s; `--total` caps the whole run from the start: each target gets an equal part of what is left, at most `--time`, a tenth of the budget is kept for checking findings, and targets that got no time are listed as NOT FUZZED, in text and as `no_time` in `--json`, never silently dropped; not in SARIF), classify, one entry per root cause (`--max`, `--target ID`). `--since REF` fuzzes only functions in packages with Go files changed since REF (for a pull request: the base branch), so a PR run takes minutes; nothing changed means exit 0 and an empty SARIF. `--sarif FILE` writes SARIF 2.1.0 for GitHub code scanning (fingerprint from the root-cause signature; no crash input and no panic text from the code under test). `--conf fuzz.conf` reads `MODULE_DIR` and `DEFAULT_FUZZTIME` (plain values only, the file is never executed). `--reproduce` replays each kept input in the default matrix of the reproduction contract (cold-input x3 in the single-input form `-run '^Fn$/^input$'`, warm-function x1) and prints `reproduction` in `--json`: records of runs and fails per mode (input by hash, never bytes) and the verdict derived from them (package `repro`, schema `repro/schema.json`, `docs/design/2026-12-10-reproduction-contract.md`). Starved mode is not in the engine; it lives in `ops/`. Off by default (four extra `go test` runs per finding). Exit 1 when something was found |
| `crbx-fz confirm` | measure kept inputs again without fuzzing (`--target ID --input FILE|DIR`). Same checks as `quick`. Cost findings are repeated at 1,2,4… times the input and judged by growth per doubling (x2 linear, x4 quadratic). `--against DIR` runs the same input on another tree (vulnerable vs fixed: a finding on both is not tied to the fix), `--newer` checks the newest module version in the local module cache (offline; the cache can be behind the latest release, and the output says so). `--latest` (with `--newer`) asks the Go module proxy (`--proxy`, default proxy.golang.org) for the latest release, downloads it when the cache is behind and checks that; it USES THE NETWORK and sends the module path and version only, `--known` looks the module up in OSV (opt-in, uses the network, sends the module path only). `quick` takes the same three flags |
| `crbx-fz vdiff --target ID --input FILE|DIR (--newer [--latest] | --against DIR)` | replays kept inputs on the pinned tree and on another version of the module and lists the inputs on which the two differ. Classes: `fixed-in-latest` (the pinned version panics or times out, the other does not), `regression-in-latest` (the reverse), `behaviour-change` (a different result word, or the same word and different results). A difference is a lead for a person to read, not a finding: the recall benchmark does not count it and it is not added to the registry. Each input is compared on its result word (`ok`, `error`, `panic`, `timeout`; a fatal runtime error that ends the process counts as `panic`) and on a hash of the normalised results. Normalisation is fixed and generic: bools, integers, floats, strings, byte slices and slices or arrays of those are hashed by value, an error by its type and never its text, a nil as nil. A result that holds a pointer, map or struct is not hashed: that call is compared on the result word alone and the output says so, as it does for pair targets and for an input whose two calls disagree (`unstable`). Two builds that both panic or hang on an input are not compared. `CRBXFZ_VDIFF_WORD_ONLY=1` drops the results from the comparison (it is the knob the red proof of the tests uses). Network: none unless `--latest`, which is the same as in `confirm` (module path and version only, `--proxy`); the replay itself runs with `GOPROXY=off`. Exit 0 no difference (or nothing to compare: the tree already is the newest cached version), 1 differences, 2 usage or build error. A pinned tree that cannot be written into (a directory of the module cache) is replayed on a temporary copy; stderr says so. Input bytes never appear in the output, only a short digest |
| `crbx-fz export-features [--format tsv\|json] PATH...` | one row per kept crashing input, for what may leave a closed folder: `sha256`, `length`, `class`, `oracle`, `target`, `found_at`, `defect_id`. The bytes are never written. PATH is a corpus file, raw input file, or a directory searched for `go test fuzz v1` files (`DIR/.crbx-fz`, a `testdata/fuzz` directory, the runner's findings directory, harvest or lane crasher bundles; checked-in seeds under `testdata/fuzz` are listed too, the files do not say which they are). `sha256` and `length` are of the decoded value of a one-value corpus file, else of the file as stored. The engine does not store a class per input: it comes from `--manifest FILE` (JSON array of `{sha256, defect_id, class, oracle, target, found_at}`) or a harvest bundle's `meta.txt`, else `unclassified`. `defect_id` comes from the manifest or `--defect-id`. A run that was killed without saving an input has no row. Before writing, every field is held to a fixed shape and at most 128 bytes, and the values are searched for each input raw, hex, base64 and Go-quoted (`features.CheckOutput`, `features.CheckFields`, callable by other commands); not seen: inputs under 6 bytes, pieces under 12 bytes, any other transformation. Nothing is run. Exit 0 written, 1 refused (nothing written), 2 usage or read error |

```sh
cd engine && go run ./cmd/crbx-fz discover --max 20 /path/to/module
cd engine && go run ./cmd/crbx-fz discover --json /path/to/module
cd engine && go run ./cmd/crbx-fz harness --max 10 /path/to/throwaway-checkout
```

`discover` is deterministic: go/packages and go/types, a list of signature
classes, a ranking where every point has a one-line reason. It never runs the
code it reads.

Gate: `cd engine && go vet ./... && go test ./...`; moves into `scripts/check.sh` with the public move.

## CI template

`engine/ci/crbx-fz-quick.yml` runs `crbx-fz quick --since <base>` on pull requests and fails the check when a short fuzz run finds something. Actions are pinned by commit. SARIF upload to Code Scanning is off by default: on a public repository it shows the class, file and line of an unfixed bug to everyone, so enable it only for a private repo or for findings you are ready to show. The engine is not published yet, so the old `go install` step could not work. `engine/ci/install-crbx-fz.sh` replaces it: it uses a `crbx-fz` already on PATH, else builds from a checkout that holds `engine/` (`CRBXFZ_SRC_DIR`), else `go install`s the published module (`CRBXFZ_MODULE_VERSION`, set at release), else, only as an explicit opt-in (`CRBXFZ_SRC_REPO`, default `keyorixhq/corobix`, or `CRBXFZ_SRC_TOKEN` for a private fork), clones that repository at `CRBXFZ_SRC_REF`. The runner is the repository variable `CRBXFZ_RUNS_ON` (default `ubuntu-latest`). `engine/ci/crbx-fz-selftest.yml` is a daily `crbx-fz selftest` (about 5 minutes of CPU): red means an oracle broke, so do not trust a clean `quick` until it is green.

## Which oracles apply to a target

`crbx-fz discover` says which checks each target gets. In `--json`, every entry of `targets` and `overflow` has `oracles` (ids applied by default) and `available` (checks that would apply with an option, each as `{"id": ..., "option": ...}`); both are always arrays. The text output shows the same in one `oracles:` line per target. The table is `oracle/oracle.go`:

| id | applies to | option |
|---|---|---|
| `panic`, `stack-overflow`, `timeout`, `out-of-memory`, `allocation-limit`, `allocation-amplification`, `superlinear-cost`, `nesting-cost` | every target | |
| `round-trip` | encode/decode pairs | |
| `sibling` | sibling pairs | |
| `c-fault` | targets marked `cgo` | |
| `c-sanitizer` | targets marked `cgo` | `quick --asan` |
| `version-differential` | every target | `vdiff` |

The `out-of-memory` guard collects once before it decides: when the heap is above the limit it runs a garbage collection and reports only if the heap is still above the limit, so it counts live memory, not garbage that the collector has not freed yet.

An id names a check, not a finding class: both allocation checks report `unbounded-allocation`, and both cost checks report `superlinear-cost`. `oracle/oracle_test.go` compares the table with the generated harness, so add the row in the same change as the check.

## Run metrics of `health`

In `--json` every entry of `results` has, when the run said so: `execs`, `execs_per_sec` and `new_interesting` (from the last `fuzz: elapsed:` line of `go test`; the rate is that of the last interval, not an average), `elapsed_s` (killed copies only: the time to kill in whole seconds of fuzzing, or `"seed"` when a starting input already failed) and `wall_s` (build and fuzzing). `totals` has `wall_s` (the whole run) and the median and minimum `execs_per_sec` over the copies.

`--metrics` prints the same as text, one line per copy (without it the text output is unchanged), and on Linux also samples the `go test` process tree from `/proc` every 2 s: `cpu_s` and `peak_rss_bytes` per copy, `totals.cpu_s` summed over the copies. Both include the compiler and linker. The memory peak is the highest sample, so a short spike can be missed; shared pages count once per process. On other systems these fields are absent and `resource_note` says why.

## Run telemetry

One directory per run, `schema: 1`: `manifest.json` (cores, RAM, OS, Go version, engine version and commit, the cut-down command line, start, end, exit code, optional price), `host.jsonl` (CPU busy, load, memory available, swap, and where readable PSI, disk busy, CPU temperature), `events.jsonl` (`ts`, `phase`, `start|end|note`, `id`, small string fields) and `results.jsonl` (`kind`, `id`, `outcome`, `wall_s`, optional `execs`, `execs_per_sec`, `new_interesting`). Format, limits and what is never recorded: `docs/design/2026-12-11-run-telemetry-schema.md`.

```sh
crbx-fz record --out run1 --price-per-hour 0.12 -- sh driver.sh   # run1 must not exist
crbx-fz record report run1
crbx-fz plant ... --telemetry run1 --isolated                     # results and events of plant; health takes the same flag
echo "CRBX-EVENT build start engine jobs=2" >> "$CRBX_EVENTS"     # from inside driver.sh
```

`record` passes stdin, stdout, stderr and the exit status through (128+N when signal N ended the command, 127 when it did not start, 2 when nothing could be recorded; then the command is not run). SIGTERM and SIGHUP are passed on to the command; SIGINT is not (a terminal already sends it to the command). The host is sampled on Linux only; elsewhere the manifest says so. `--telemetry` is off by default, may name a directory that exists, writes no manifest or host samples, and a failure to write it is a warning, not a failed run.

Never recorded: input bytes, crash data, output of the command, the environment, argument values other than paths. These rules stop accidents; they cannot stop a program that deliberately puts a secret into a path or an event.

The shared test vector `telemetry/testdata/vector.tsv` and its golden files `telemetry/testdata/golden/` define the byte format; the Go writer is tested against them, and the keyorix bash writer will be checked against the same golden files later.

## Cost oracle (superlinear growth)

The generated harness repeats a sampled input k, 2k and 4k times and compares cost per doubling. Two arms: allocation (bytes and count, deterministic runtime counters) and CPU time (process CPU clock, best of three, never wall time, because wall time inflates with load). The time arm is judged only when the largest variant costs at least 3 ms of CPU and the smallest at least 50 us, and it fires when the log-log slope of the three points gives more than 3x per doubling (linear is about 2x, quadratic about 4x). The design follows Keyorix `internal/fuzzutil/boundedwork`; the CPU clock needs linux or darwin, elsewhere only the allocation arm runs.

## Registry record (`finding.json`)

`crbx-fz quick --findings DIR` writes one JSON file per root cause into `DIR`, named by the signature, so a
re-run overwrites its own file. It is the record the findings registry already keeps (one JSON file per finding),
not a second format: `title`, `module`, `class`, `severity`, `dates.found`, `repro`, `signature`,
`triage` use the registry's names. What the engine cannot know is left for intake: `id`, `scope`, `disposition`,
`dates.reported` and later. `severity` is always `unrated` (a person rates it); the engine's own verdict is in `triage`.

Every record is checked before it is written (`finding.Validate`): fixed schema string `crbx-fz.finding/v1`, relative
location, `repro.input_kept` false, and `evidence` only for Go runtime errors (index out of range, nil dereference),
one line, at most 160 bytes. The crashing input is never in the record, only a command that finds the failure again.
The same rule decides what SARIF may say (`run.Finding.RuntimeMessage`).

## Who is at fault, and who decided

A record carries an `attribution` block with two separate axes: `fault` (where it broke: `library`, `harness`, `runner`, `unknown`) and `verdict` (what it means: `library_defect`, `harness_defect`, `expected_rejection`, `known_class`, `unresolved`). A panic inside library code is `fault: library` even when the verdict is `expected_rejection` (a deliberate guard).

The engine only writes a **proposal** (`proposed_by: rule`; `llm` is reserved for a model's suggestion). The first rules are deliberately cautious: every frame in the generated harness means `harness_defect`; no frame of the code under test, or a rating of `NEEDS HUMAN`, means `unresolved`; `BY-DESIGN` means `expected_rejection`; `DEFECT` and `POSSIBLE VULNERABILITY` mean `library_defect`, not yet replayed against a fixed baseline. `confirmed_by` is set by `crbx-fz finding confirm --by NAME --verdict V FILE` and by nothing else.

`crbx-fz finding gate FILE...` exits 0 only for a `library_defect` a person confirmed. Any step that leaves the machine (report, issue, advisory) must pass it first; a proposal from a rule or a model never does. The block is additive to `crbx-fz.finding/v1`: check that registry intake ignores unknown fields before the first import.

## Target list (keyorix `targets.conf`)

`crbx-fz targets` reads the format keyorix already uses (`scripts/fuzzing/targets.conf`, generated from `scripts/fuzzing/targets.d/`): one target per line,

```
<go-package-path>|<FuzzFuncName>|<go-test-fuzztime>
```

Lines that are empty or start with `#` are ignored. The target id is `<package with / as ->__<FuzzFunc>`, the base name of its `targets.d` file. `--budget targets.d/BUDGET.tsv` adds the priority (`high`, `medium`, `low`; a target with no line is `medium`). A line that is not three fields, an empty field, a function that does not start with `Fuzz` or a repeated package and function is an error with its line number; a fuzztime that is neither a duration nor `<n>x` is a warning. Nothing is run or expanded and the files are never written.

## Oracle-health entries (keyorix `entries.d`)

`crbx-fz entries --dir scripts/fuzzing/oracle-health/entries.d` reads the entries of keyorix's oracle-health script into the engine's defect record (step 3 of `docs/design/2026-12-11-one-rig-oracle-health-plant-unification.md`; package `entries`). `crbx-fz plant --entries DIR` runs the plant ones (see "Plant seeds mode and entries").

One `<id>.conf` per entry, `KEY=VALUE` lines, no shell evaluation, as `oh_parse_conf` reads them: a line starting with `#` and an empty line are ignored, any other line needs a `=`, nothing is trimmed, the last setting of a key counts (with a warning). Keys: `FAMILY DESC KIND MODULE_DIR PKG RUN TARGET NEEDS MARKERS PATCH REPLAY_GEN REPLAY_DIR TIMEOUT KNOWN_BLIND HEAVY CMD VERIFIED`. Defaults (also for a key set to nothing): `KIND=plant`, `MODULE_DIR=.`, `NEEDS=none`, `TIMEOUT=300`, `HEAVY=0`. `KIND=plant` needs `PKG`, `RUN`, `MARKERS`; `KIND=selftest` needs `CMD`, `MARKERS`; `NEEDS` is `none`, `pg` or `pg-superuser`.

The patch is `<id>.patch` next to the conf, or the file(s) `PATCH` names, separated by spaces, relative to the same directory. A plant entry needs all of them; a selftest needs none.

Stricter than the script's parser: `TIMEOUT` must be a positive whole number, `HEAVY` must be `0` or `1`, a patch path must stay inside the directory, a conf is at most 1 MiB, and all errors are reported, not only the first. A directory without any `.conf` is an error.

The defect record (`Entry.Defect()`): `mode` is `seeds`, `difficulty` is empty, `requires` is `postgres` or `postgres-superuser` from `NEEDS`, `marker` is the whole `MARKERS` text (all of its ` || ` parts must appear). `RUN`, `MODULE_DIR`, `TIMEOUT`, `CMD`, `KNOWN_BLIND` and the replay keys are not part of the record and stay on the entry.

## License

The engine is source-available under the Functional Source License, version 1.1, with an Apache 2.0 future license
(`LICENSE` in this directory, SPDX `FSL-1.1-ALv2`). You may use, modify and redistribute it for any purpose except a
competing commercial product or service; internal use, research, education and professional services to licensees are
permitted. Each version becomes Apache 2.0 two years after it is made available. It is not open source until then.

The shell layer in the repository root and the early engine published before this change (public commit `8caa137`,
2026-12-07) stay under Apache 2.0: a license already granted for a published version is not withdrawn. Decisions and open
points: `docs/spec/licensing.md`.

## Outcome vocabulary

One set of words says how a harness fared against a defect, for every checker (package `outcome`, one Go type with `String`, `Parse`, `Map` and the table below): `killed-by-seeds`, `killed-by-fuzz`, `survived`, `harness-error`, `control-failed`, `wrong-marker`, `skip`, `known-blind`. Nothing already written changes: `results.tsv` keeps its columns (`defect gen lib outcome detail rerun first`), its first four words are unchanged, and the new words only appear in new situations (`--mode seeds`, `--entries`). `controls.tsv` and the telemetry keep `control-ok` / `control-FAIL(...)` / `control-FAIL:...`; the table is how to read them. The only in-repo reader of these files, `experiments/ai-harness-5/run-heldout.sh`, writes the same file format itself and reads none. Design note: `docs/design/2026-12-11-outcome-vocabulary.md`.

| Written by | Word | Unified outcome | Note |
|---|---|---|---|
| plant results.tsv | `killed-by-seeds` | killed-by-seeds | same word |
| plant results.tsv | `killed-by-fuzz` | killed-by-fuzz | same word |
| plant results.tsv | `survived` | survived | same word |
| plant results.tsv | `harness-error` | harness-error | same word |
| plant results.tsv | `wrong-marker` | wrong-marker | new in --mode seeds |
| plant results.tsv | `skip` | skip | new; the reason is in the detail column |
| plant results.tsv | `known-blind` | known-blind | new |
| plant results.tsv | `control-failed` | control-failed | new, entries mode (a control per entry) |
| plant controls.tsv / telemetry plant-control | `control-ok` | survived | the harness is green on the clean code |
| plant controls.tsv | `control-FAIL(*` | control-failed | the clean-code outcome is in the parentheses |
| plant telemetry plant-control | `control-FAIL:*` | control-failed | the clean-code outcome follows the colon |
| health telemetry health-mutant | `killed` | killed-by-fuzz | health always fuzzes |
| health telemetry health-mutant | `survived` | survived | same word |
| health telemetry health-mutant | `not-built` | harness-error | the changed copy does not compile |
| health telemetry health-mutant | `inconclusive` | harness-error | the failure could not be reproduced |
| health telemetry health-control | `ok` | survived | the harness is green on the unchanged code |
| health telemetry health-control | `failed` | control-failed |  |
| health telemetry health-control | `not-built` | control-failed | the harness does not build on the unchanged code |
| health telemetry health-control | `inconclusive` | control-failed |  |
| oracle-health.sh | `DETECTED` | killed-by-seeds | failed with the marker |
| oracle-health.sh | `MISSED` | survived |  |
| oracle-health.sh | `KNOWN-BLIND` | known-blind |  |
| oracle-health.sh | `BLIND-FIXED` | killed-by-seeds | a known-blind entry that is now killed: flagged for cleaning |
| oracle-health.sh | `WRONG-MARKER` | wrong-marker |  |
| oracle-health.sh | `CONTROL-RED` | control-failed |  |
| oracle-health.sh | `PLANT-STALE` | harness-error | the patch does not apply |
| oracle-health.sh | `PLANT-BROKEN` | harness-error | the planted run did not build or run |
| oracle-health.sh | `SKIP` | skip |  |

`TestTableIsDocumented` keeps this table equal to `outcome.Table`.

## Plant seeds mode and entries

`crbx-fz plant ... --mode seeds` never fuzzes: each run is one `go test -v` of the harness packages (tests and seed corpus), classified as `oh_classify_run` of oracle-health.sh does: `ERROR` (a `[build failed]`/`[setup failed]` line, `no tests to run`, `no test files`, or a green exit with no `--- PASS` line) is `harness-error`; a non-zero exit is a failure; a green exit with only a top-level `--- SKIP` is a skip. A harness needs no Fuzz function there, and a harness-error is not rerun. `--mode fuzz` (default) is the run described in the table above and is unchanged.

**Marker rule (seeds mode).** A defect with a `marker` (an optional `marker` column of `defects.tsv`, or `MARKERS` of an entry; parts separated by ` || `, fixed strings, all must be printed) is killed only if the failing planted run prints every part. The order is that of the script: the planted run happens first, so a harness that stays green is `survived` whatever the marker; a failure that lacks a part is `wrong-marker` (`failed without: ...`); a failure whose marker the green control run already prints in full is generic and also `wrong-marker`, unless the defect id is in the list `--generic-markers-exempt FILE` (one id per line, `#` comments; a directory is read as its file `generic-markers-exempt`). The marker text comes from the defects/entries, the detail never holds text of a run. The fuzz mode ignores markers.

**skip / heavy / known-blind.** Optional `defects.tsv` columns `heavy` (`1`), `requires` (comma separated names) and `known_blind` (text). A heavy defect is `skip` ("heavy entry, pass --heavy") unless `--heavy`. A requirement name is met only if `--require-env NAME=VAR` (repeatable) maps it to an environment variable that is set; the engine knows no names (for oracle-health: `--require-env postgres=KEYORIX_TEST_PG_DSN --require-env postgres-superuser=KEYORIX_TEST_PG_DSN`). The skip reason names the variable, never its value. A `known_blind` defect that survives is `known-blind` (not a failure); one that is killed stays `killed-by-*`, its detail says to remove it from the list, and it fails the run (`BLIND-FIXED` of the script).

**`--entries DIR`** loads a keyorix `entries.d` with package `entries` (read only) and runs the `KIND=plant` entries in seeds mode on `--lib` (the tree root; `--defects` and `--harness` are not used). Per entry, in one copy of the tree: the `REPLAY_DIR` files are copied to `<MODULE_DIR>/<PKG>/testdata/fuzz/<TARGET>`; the control `go test PKG -run RUN -count=1 -v -timeout TIMEOUT` in `MODULE_DIR` must be green (`control-failed` if not, `skip` if it skipped itself; the planted run does not happen); the patch files are applied with `patch -p1`; the planted run follows, then the marker rule. `controls.tsv` has one row per entry (`gen`, the entry id in the `lib` column, `control-ok` or `control-FAIL(<outcome>)`). Not supported and listed as `skip` with a fixed reason: `selftest-not-supported` (KIND=selftest), `replay-gen-not-supported` (REPLAY_GEN is never run), `module-dir-not-local`, `pkg-not-a-package-path`, `replay-dir-not-local`.

Results: the usual `results.tsv`/`controls.tsv` plus a table of the count per outcome. Exit codes in seeds mode, as the script: 0 all healthy (skips and known-blind are listed, not failures), 1 a control is red, or a defect survived (and is not known-blind), has the wrong marker, ended in harness-error or is a fixed known-blind entry, 2 usage or setup, 3 nothing failed but something was skipped, with `--strict`. `--isolated` stays required.
