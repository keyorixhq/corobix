# ESEED2 pre-registration: token seeds and encoder-derived seeds (2026-12-18)

Registered before any measurement. Contains no results.

## Background

Recall run 3 (60 s per target) found 3 of the 20 benchmark entries. The harness generator already reaches all 20 entry points (field `fuzzed=1` in every run 3 result), so the bottleneck is search, not reach. Go native fuzzing has no dictionary support, so token knowledge can only enter through starting inputs (seeds). `CollectSeeds` today takes: files in the package testdata (up to 16), string literals of the package's tests (structured ones first), PEM blocks from test literals, then a few generic seeds, capped by `DefaultSeeds`.

## (a) Scope

1. **Token seeds.** From the package under test (non-test `.go` files of the package directory and of its direct sub-directories), extract string, rune and byte literals that occur in switch cases, comparisons, map keys and keyword tables (the tokens the parser reacts to). Compose short structured seeds from them: single tokens, token pairs and triples joined by a small fixed set of separators (space, newline, comma, colon, quote-wrapped, bracket-wrapped). Deterministic order, size cap 512 bytes per seed, cap of 64 extra seeds per target.
2. **Encoder-derived seeds, only if (1) is done and green.** When the package exports a function that returns `[]byte` or writes to an `io.Writer` from basic-type arguments (names like `Marshal*`, `Encode*`, `Write*`, `Append*`, `String`), call it at seed-generation time inside the generated harness helper with a few fixed basic arguments and use its output as a seed. The call is wrapped in recover and a time limit; never in the engine process itself.

## (b) Primary metric (offline, no fuzzing)

For each of the 20 entries of `bench/recall/benchmark.json` on its VULNERABLE tree (read-only trees at `/mnt/data/recall3-stage/recall3/trees/<id>/vuln`, module cache `/mnt/data/recall3-stage/recall3/modcache`, `GOPROXY=off`; each tree is copied into the workspace before it is touched): statement coverage of the entry's package, in percent, produced by running ONLY the harness seed corpus (`go test -run '^FuzzCrbx_<name>$' -cover -coverpkg=<package>`). Baseline = current main generator. Treatment = the new generator. Count the entries whose coverage rises by at least 5 percentage points.

- Success: 8 or more of 20.
- Partial: 5 to 7.
- Negligible: 4 or fewer.

Secondary, no threshold: median change; entries where coverage falls. An entry that cannot be built or validated offline is recorded as not measurable and is excluded from both baseline and treatment (the denominator stays 20; the thresholds are applied to the count literally).

## (c) Hard constraints

- The generated harness for every entry still parses, type-checks and validates (status `validated` or the same status as baseline).
- No seed makes a target crash or hang that did not before. A new seed-crash status is a regression and is reported.
- The existing 7-entry golden harnesses stay byte-identical except for the seed file.
- All existing engine tests stay green.
- Generated code compiles with go 1.11/1.12 modules (no numeric-literal underscores).
- Seeds contain no crash bytes from any registry.
- Total harness generation time per target grows by less than 2 seconds.

## (d) Anti-overfitting

Rules are generic. No special case keyed on a module, function name or benchmark id. The generator does not read `benchmark.json`. Every rule that only one entry benefits from is listed in the report.

## (e) Exclusions

No fuzz runs, no model calls, no network. The results are coverage on the benchmark the work was tuned on, not recall; coverage does not mean findings.
