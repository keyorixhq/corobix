# health: cost mutants are opt-in, never in the logic kill rate, and run only in an isolated zone

`crbx-fz health --cost-mutants` (`health.Options.CostMutants`, default off) plants the cost operators of
`health/cost.go` (`cost-quad-time`, `cost-alloc`, `cost-alloc-quad`, `cost-goroutine`, `cost-disk`, `cost-net`).

1. **Off means unchanged.** Without the flag the set of copies, the order, the JSON (no `cost` section, no `family`
   key) and the text are what they were before the option existed. `CalleeMutants` and the cost copies share
   `calleeDecls`; the logic copies are not touched.
2. **Separate class.** A cost copy has `family: "cost"` and is counted only in `Report.Cost`
   (`class: "cost"`, killed/survived/not_built/inconclusive in total and per operator). `Report.Mutants`, `Killed`,
   `Survived`, `KillRate` and the survivor classes (reach, equivalent, reachable-unobserved) never include one;
   `labelReach` and `labelClasses` skip them. (`Outcome.class` keeps its meaning: how a harness reported a kill.)
3. **A cost copy does not change the result.** The extra work is inserted at the start of the body on the line of the
   opening brace (no line moves), uses only `crbx`-prefixed names and aliased imports, keeps its sink in a package-level
   `sync/atomic.Value` (so no data race a `-race` harness could report), and never touches a return value.
4. **Isolated zone.** A cost copy writes a temp file it does not remove (`cost-disk`), dials 127.0.0.1:9 (`cost-net`),
   leaks a goroutine per call and allocates up to 256 MiB. Run it only in an isolated zone (a throwaway container or VM
   with its own TMPDIR and no route out of loopback). On pve01 a health run needs the owner's yes and `GATE=ALLOW`.
5. **A survivor is not a defect by default.** A harness with only crash and logic oracles is EXPECTED to let every cost
   copy survive; the report says so. Only a harness that is meant to bound cost (resguard, boundedwork, complexity)
   is judged by this class.

Guarded by `health/cost_test.go` (fixture `health/testdata/costfix`): `TestCostMutantsCompileAndAreKilledOnlyByCostOracles`
(the harness with a cost oracle passes on the original and fails on every copy it should catch; the harness with only a
logic oracle passes on all; a copy that changes a result or does not compile fails it),
`TestRunWithCostMutantsAreAClassOfTheirOwn` (fails when `labelClasses`/`labelReach` stop skipping cost copies, watched
red), `TestCostOffLeavesLogicOutputUnchanged`, `TestCostOperatorsFollowTheParameters`, `TestCostMutantsAreDeterministicAndParse`.
Limits: the extra work is proportional to the input, so seeds of a few bytes cost almost nothing; the time oracle of the
fixture uses a wall-clock threshold with a very wide margin; `cost-net` and a harness without a network check are
not exercised beyond "survives".
