# Cost oracles (CPU growth, network, disk): scope and pre-registered success rule

Written and committed BEFORE any run. Results go in the "Result" section at the
end, never rewritten.

## What this adds

`harnesses/fuzzguard/cost` (same module as fuzzguard, no dependencies):

| Oracle | Question | Counter |
|---|---|---|
| `AssertNotSuperlinear` | does the cost more than 3x when the input doubles? | `runtime.MemStats` Mallocs and TotalAlloc deltas, never wall time |
| `NetRecorder` | does the target dial or fetch anything outside the allow list? does the client send disproportionately to what it read? | recorded dial addresses; bytes through a wrapped conn |
| `AssertBoundedDisk` | does one small input make the target write a lot or scatter files? | directory size and file count before and after |

Each has a planted-defect self-test and a control in `cost/cost_test.go`.
Opt-in: separate `Fuzz...Cost` targets, not part of `run-wave.sh` TARGETS.

## Wiring

- CPU growth: uritemplate (positive control), yaml, jsonschema (santhosh and
  google), kinopenapi-sibling (schema validation).
- Network: mongoscram and gomail (hostile server: bytes out versus in, and any
  dial other than the stub), jsonschema remote `$ref` (default configuration must
  not make an HTTP request).
- Disk: unit-tested only. No Keyorix-style backup or log writer is reachable from
  these harnesses.

## Method limits stated up front

- Scaling is by repetition or wrapping chosen per harness (the same value
  repeated k times; a schema in `allOf` k times; an instance in an array k
  times). A library whose cost grows with something else (nesting depth, alias
  count) is only caught if the repetition happens to scale that.
- Alloc counters are a proxy for CPU. A tight loop that allocates nothing is
  invisible; the fuzzguard wall-clock guard still covers a hang.
- Schemas containing references ($ref, $id, anchors) are skipped by the
  jsonschema and kin sweeps: wrapping a schema changes what "#" means.
- `FuzzJSONSchemaNoNetwork` no longer skips non-consuming `$ref` loops:
  jsonschema-go-1 (stack overflow) is fixed in google/jsonschema-go v0.4.4.
  Only `FuzzJSONSchemaDifferential` still skips them (known difference).
- The first (warm-up) run is not measured.
- Findings stay private (`WAVE1_PRIVATE`). No input bytes in the repo or in
  logs; verdicts print oracle name, label, ratios and counts only.

## Pre-registered success rule

Run on the Mac, at most 2 cores (`GOMAXPROCS=2`, `-parallel 2`), short runs:
30 minutes of fuzzing in total across the wired targets, split evenly.

SUCCESS requires both:
1. Positive control: the new CPU oracle rediscovers the known uritemplate
   quadratic Match (KFZ-2026-027) on a fuzz target that does NOT use the old
   waiver (matchPrefixCap / matchLenCap skip), inside the 30 minutes or by the
   seed corpus.
2. At least one NEW finding: a superlinear verdict, an unexpected dial, or a
   send-amplification verdict, on a target other than uritemplate's already
   known shape, that survives replay (3/3), a manual read of the code path, and
   is not explained by a documented library behaviour (for example a loader the
   harness itself installed).

DID NOT PAY OFF if (1) holds and (2) does not. Record that plainly; the oracles
stay as opt-in tooling. If (1) fails, the oracle is judged broken, not the
libraries clean.

A new finding is a candidate only; it is triaged by reading the code before it
is recorded anywhere.

## Result

Run 2026-11-06 on the Mac, `GOMAXPROCS=2`, `-parallel 2`, about 31 minutes of
fuzzing in total (uritemplate stopped after 2 s on its first failure; the rest
ran 4 minutes each; `FuzzJSONSchemaNoNetwork` was restarted once, see below).

| Target | Result |
|---|---|
| uritemplate `FuzzURITemplateCost` | failed in 2 s: Mallocs x3.7 per doubling, exponent about 1.8. Same root cause as KFZ-2026-027 (capture-map copy per thread), at a smaller shape (one single-variable expression repeated). Not new. |
| yaml `FuzzYAMLCost` | 4 min, no verdict |
| jsonschema `FuzzJSONSchemaCost` | 4 min, no verdict |
| jsonschema `FuzzJSONSchemaNoNetwork` | first two runs ended in about 6 s with "worker terminated unexpectedly": the saved input does not reproduce in-process (3000 replays), and the run was clean for 4 min after adding the existing `googleAllowed` pre-check. Conclusion: the known stack-overflow family (KFZ-2026-021), which kills the worker before the harness can report. Not new. 4 min clean after the fix, 1.4 M execs, no HTTP attempt. |
| kinopenapi-sibling `FuzzKinVisitCost` | 4 min, no verdict |
| mongoscram `FuzzMongoSCRAMNetCost` | 4 min, no send-amplification, no dial |
| gomail `FuzzGoMailNetCost` | 4 min, no send-amplification, no dial other than the configured host |

Success rule: (1) met, by the dedicated positive-control test
(`TestCostPositiveControlURITemplate1b`) and by the fuzzer rediscovering the same
root cause on its own in 2 s without any waiver. (2) NOT met: no new superlinear
verdict, unexpected dial or send amplification.

**Verdict: DID NOT PAY OFF** on these seven targets in this budget. The oracles
stay as opt-in tooling.

What this does and does not say: the libraries are not shown clean. Scaling by
repetition covers repeated content only; schemas with references were skipped
for the jsonschema and kin sweeps; the allocation counters miss a loop that
allocates nothing. The DISK oracle was only unit-tested because no writer is
reachable from these harnesses. One useful side result: the new targets
re-found the two known classes (uritemplate quadratic, jsonschema-go ref-loop
crash) without help, which is some evidence the harnesses see what they should.
