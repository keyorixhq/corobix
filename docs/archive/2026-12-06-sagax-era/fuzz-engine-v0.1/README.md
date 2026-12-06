# Sagax

Fuzzing for Go that does not need a security background.

You run two commands in your module. Sagax finds the functions that read
untrusted input, writes the fuzz harnesses, proves each harness can actually
see a bug, fuzzes for a fixed time, and explains what it found in plain
language. No fuzz targets to write, no crash dumps to read.

> Status: v0.1, deterministic core. No AI layer yet (see "What is stubbed").
> Not published; module path is a placeholder.

## 10-minute quickstart

Requires Go 1.22+ and a Go module with a `go.mod`. Works offline.

```sh
go build -o sagax ./cmd/sagax          # once, in this repository
cd /path/to/your/module

sagax init                              # ~1 min: find targets, build and verify harnesses
sagax run --time 5m                     # fuzz, then triage
sagax explain S-0001                    # what a finding means, how to reproduce, how to fix
```

Before trusting a clean result, check the tool itself:

```sh
sagax selftest                          # ~3 min: planted bugs must be found, correct code must stay quiet
```

Everything Sagax writes lives in `.sagax/` (add it to `.gitignore`, except the
regression inputs you choose to keep). It never edits your source files. Fuzz
runs use at most 2 cores; they are safe on a laptop.

## What you get

`sagax init` prints the functions it chose and why (`.sagax/targets.md`), and
what it saw but did not touch and why (`.sagax/todo.md`): for example
functions that delete files or need a constructor it cannot build.

Each harness is checked three ways before it counts:

1. it compiles;
2. the starting inputs (your own test literals and testdata, plus generic
   samples) run through it cleanly;
3. **planted-defect check**: a copy of your function that panics on entry is
   swapped in with `go test -overlay`; the harness must fail with that panic.
   A harness that cannot see a bug is rejected, not trusted.

`sagax run` then fuzzes with `go test -fuzz`, splitting the time by target
score, and `sagax triage` turns failures into findings:

```
S-0001  DEFECT   sample.Header crashes with an out-of-range index or slice bound
```

Each finding has a class from a closed list, a rating with the rule behind it
(`DEFECT`, `POSSIBLE VULNERABILITY`, `BY-DESIGN`, `NEEDS HUMAN`), a
reproduction count, and the commands to reproduce and keep it fixed.

## Checks (oracles)

| Check | Finds |
|---|---|
| panic / crash | index and nil panics, stack overflow, hangs (watchdog), out-of-memory |
| bounded allocation | one call allocating far more than the input justifies |
| superlinear cost | allocation growing faster than the input (inputs repeated 1x/2x/4x; exact counters, never wall time) |
| round-trip | `Decode(Encode(Decode(x)))` differs from `Decode(x)` when an encode/decode pair is detected |

## For CI

```sh
sagax ci --time 1m --sarif sagax.sarif   # replay saved inputs, fuzz briefly, exit 1 on a non-by-design finding
```

Every command takes `--json`.

## What is stubbed for the AI layer

`internal/ai` defines three interfaces (`HarnessWriter`, `Explainer`,
`Ranker`) with deterministic defaults that decline. A model may later propose
a harness for a signature the templates cannot drive, write the explanation
prose, or adjust the ranking. It may not replace the measured class,
signature, reproduction count or the validation steps above.

## Limits you should know

- Templates cover `[]byte`, `string`, `io.Reader`, scalars, `context.Context`
  and simple structs, as plain functions or as methods on a type with a
  no-argument constructor. Everything else is listed in `.sagax/todo.md`.
- The corpus lives in Go's own fuzz cache plus the failing inputs Sagax saves;
  there is no separate corpus store yet.
- Findings are not minimized beyond what `go test -fuzz` does.
- Side-effect screening is by direct calls and name, not a sandbox; the macOS
  build does not restrict network or filesystem access of the code under test.
- cgo targets are not handled in v0.1.
- The module must build as it is. If `go.sum` is missing entries Sagax says
  so and stops; it never edits `go.mod` or `go.sum`.
- The time box is honored by running fewer targets: each gets at least 15 s
  plus about 5 s start-up, so `--time 2m` fuzzes the 6 highest-ranked targets.
- A target whose starting input already fails (often a missing constructor, a
  `Must*` function) is listed in `.sagax/todo.md`, not fuzzed.

See `docs/PREREG.md` for the pre-registered success rule and `docs/RESULTS.md`
for what happened.
