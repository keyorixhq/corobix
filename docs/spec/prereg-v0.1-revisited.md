# The sagax-fuzz v0.1 pre-registered rule, run on the current engine

Date: 2026-12-09. Rule and first results: `docs/archive/2026-12-06-sagax-era/fuzz-engine-v0.1/PREREG.md` and `RESULTS.md`
(that run: rule not met, 3 of 5 libraries; a tuned second run met it on 4 of 5 but did not count).

Not independent evidence. The five libraries were the test set the old tool was tuned on; the engine is a different
code base that took its ideas from that tool; S4 was checked by the engine's author; the old "no real library has been
run" condition no longer holds. Read this as a regression check of the old claim, not as a new pre-registered test.

## Setup

Same libraries at the same tags (yaml.v3 v3.0.1, toml v1.6.0, cbor v2.10.0, uritemplate v3.0.2, gjson v1.20.1),
unmodified copies from the module cache, same MacBook Air, default Go environment (no `-mod=mod`).
Command: `crbx-fz quick --time 15s --max 6` (the engine has a per-target time, not a total box: 6 targets of 15 s is
the closest to `run --time 2m`). Network off: no `--known`, no `--newer`.

## Result against S1-S4

| Library | wall | targets validated (harness run) | fuzzed | findings | S1 | S2 | S3 | S4 |
|---|---|---|---|---|---|---|---|---|
| yaml.v3 as checked out | 0 s | none: stops at package loading | - | - | - | **fail** | - | - |
| yaml.v3 after the fix the message names (`go mod download gopkg.in/check.v1` in a copy) | 75 s | not counted separately | 5 | 2 (see below) | ok | ok | ok | ok for `Unmarshal`, `Decoder.Decode` not reproduced by hand |
| toml | 76 s | 8 (+1 seed-crash) | 6 | 5 (see below) | ok | ok | ok | ok |
| cbor | 123 s | 16 | 6 | 0 | ok | ok | ok | ok |
| uritemplate | 112 s | 6 | 6 | 0 | ok | ok | ok | ok |
| gjson | 99 s | 33 (+1 seed-crash) | 5 | 0 | ok | ok | ok | ok |

4 of 5 libraries meet S1-S4 as checked out, the same as the old tuned run, and without a fix cycle. With the one-line
fix the engine now names, 5 of 5 do. The engine's selftest passed (last section). yaml.v3 as checked out fails S2 for the
reason it failed in 2026-11: the module does not load because `go.sum` lacks an entry (`gopkg.in/check.v1`). That is the
library's fault, not the engine's. The engine used to print Go's raw error; it now says "library-caused" and gives the
command (task 2 of this session, same PR, `discover/loaderr.go`).

## What the toml run found (private, not reported anywhere)

All five were reproduced outside the engine with a ten-line program using only the public API.

- Four are one problem: `toml.Unmarshal`, `Decode`, `DecodeReader` and `Decoder.Decode` take quadratic time on
  unterminated nested arrays. Input `1220= [[{` repeated k times: x3.1 to x4.4 per doubling, 0.58 s at 37 KB
  (`Unmarshal`); `000 ={0C` repeated: x3.8 to x3.9 per doubling, 0.79 s at 33 KB (`Decoder.Decode`). Checked on v1.6.0
  (the latest release) and on master d733fc535 (2026-08-18): the same, 0.85 s at 37 KB. The engine's own confirmation
  said "not confirmed" for `Decoder.Decode` although it grows the same way: a false negative of the confirm step,
  noted below. One keyword search of the upstream issue list returned nothing; the list was not read through.
- One is the round-trip inconsistency the old run found: `Unmarshal` accepts a date in year 0, `Marshal` writes it as
  `-0001-12-31`, `Unmarshal` rejects that. Same as 2026-11.

Severity: low (a few tens of KB of crafted input costs under a second). Reachability for Keyorix products not assessed.
Whether to report, and how, is the owner's decision; nothing was published.

## The old tool's defects, one by one

| # | Old defect (RESULTS.md) | Current engine |
|---|---|---|
| 1 | cost oracle false positive: allocation counters flushed in span steps | `guard.go.txt` reads exact `MemStats` for the sampled check and says why `runtime/metrics` is not used for ratios; measured costs are repeated in a quiet process (`confirm`) |
| 2 | harness handed a slice with spare capacity (non-reproducible panic) | carried over: `Rest()` and chunks are cut with a full slice expression (`b[:n:n]`) |
| 3 | a planted defect that did nothing (compiler removed the allocation) | selftest module has one planted defect per oracle with a control for each; whether every planted allocation is kept alive was not re-inspected here |
| 4 | macOS `/tmp` symlink broke the overlay key | carried over: `EvalSymlinks` on the paths used by the planted-defect check |
| 5 | bounded-allocation oracle failed to reproduce its own findings (minimizer shrinks to just over the limit) | carried over: 1 MiB slack in the limit, crossing confirmed with exact counters |

The five changes of the old second run:

| Change | Current engine |
|---|---|
| skip `Must*` functions | carried over (`discover`) |
| skip map-typed receivers without a constructor | partly: receivers need a usable zero value or a constructor; the rule is general, not map-specific |
| do not run targets whose starting input already fails | carried over: `quick` runs only validated or unchecked targets and lists the rest as not run; since PR #44 the status says who is at fault (timeout, harness, target) |
| fit the number of targets to the time box | not carried over: the engine has a time per target and a target cap, no total box |
| read stack frames of the failing goroutine only | carried over (`triage/classify.go`) |
| explain a missing `go.sum` in plain language | was not carried over; done now (`ExplainLoad`: library-, environment- or unknown-caused, with the command to run) |

## yaml.v3 after the fix (private, not reported)

`yaml.Unmarshal` and `Decoder.Decode` are confirmed quadratic by the engine. Hand test with only the public API: the
9-byte input `e201: 10\n` repeated k times (a duplicate-key document: the call returns an error, but only after
quadratic work) grows x4.1 to x4.4 per doubling, 3.2 s at 37 KB. Not checked against an upstream version or the issue
list. Not assessed whether Keyorix parses untrusted YAML anywhere; if it does, this is the first thing to look at.

## Things seen in this run that need a decision or a fix

1. Load errors are now classified (done, same PR). Also found while testing it: a module whose dependency cannot be
   loaded returned "no targets" silently; it now fails with the cause named.
2. `quick` has no total time box. Overshoot is bounded by the target cap but is not a promise; the old rule scored a 50%
   overshoot as a defect. Not fixed.
3. The confirm step called a real quadratic growth "not confirmed" (`toml.Decoder.Decode`: the engine reported growth stopping
   at the largest sizes, x1.0 and x1.1 on the last two doublings). Cause not investigated: possibly the harness path for
   readers differs from the public call; the hand test shows the cost is real.
4. A seed-crash whose cause is an oracle (round trip on yaml.v3) was labelled "harness defect" because the oracle panics
   from generated code. Fixed in the same PR: cause `oracle`, "a check of the harness fired on it, a candidate finding".
5. Two seed-crashes are candidates, not analysed: `toml/internal/tag.Add` (panic on an `*interface {}` it does not
   support: likely a harness input outside its contract, internal package) and `gjson.Result.Path` (`slice bounds out of
   range [-138:]` at `gjson.go:3570`, flagged as inside the target).

## Selftest

`crbx-fz selftest` on this machine, same day: passed. 8 planted defects caught with the right class, 8 controls quiet,
coverage feedback check passed (166261 executions, 22 new interesting inputs). The round-trip defect was not found on
the first attempt and was found on the retry, as in the old tool's notes; every retry is printed.
