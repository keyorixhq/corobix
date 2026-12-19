# health: `--callee-depth N` leaves depth 1 byte-for-byte as it was, and follows calls breadth first, once each

`crbx-fz health --callees` changed the target and the same-package functions it calls directly. `--callee-depth N`
(`health.Options.CalleeDepth`, 1..4, default 1; above 1 implies `--callees`) follows the calls further
(`calleeDeclsDepth`, `CalleeMutantsDepth`, `CostMutantsDepth`).

1. **Depth 1 is unchanged.** `--callees` alone, `--callee-depth 1`, `CalleeMutants` and `CostMutants(..., callees, ...)`
   give the same copies, in the same order, with the same source bytes as before the option existed. Through `RunWith`
   and the CLI, an explicitly set depth (1 included) picks the same copies but in the order of `Select` and cut to a
   prefix by `--max` (see `health-operators-default-unchanged.md`); `--callees` alone is the old list. The JSON has no
   `callee_depth` (on a copy or on the report) and no `no_mutants_reason` unless no copy was made. Out of range
   (0, negative, above 4) is an error (exit 2 in the CLI, an error from `RunWith`), never a clamp.
2. **Breadth first, once.** Level 1 is the calls of the target in order of first call; level 2 the calls of each level-1
   function in that order; and so on. A function is changed once, at the shallowest level it is reached at (a copy at
   level 1 has no `callee_depth`; deeper ones have `callee_depth` = the level). The target is never changed through a
   call back to itself; mutual recursion ends (visited set).
3. **What counts as a call is as before:** plain `f(...)`, and `recv.m(...)` on the receiver variable of the function
   whose body holds the call (each visited method uses its own receiver variable and its own receiver type); same
   directory, no `_test.go`. A call on any other variable, through an interface, a method value or another package is
   not followed.
4. **Reach.** `labelReach` looks the copy up by its file and position in the coverage of the whole package, so it
   labels a callee copy at any depth exactly as at depth 1. Limit: the coverage is of the seeds only, and says nothing
   about whether the chain from the target to the changed line was run in the seed that covered it.
5. **Empty is said.** When no copy was made at all, `no_mutants_reason` says which scope had no operator (target only,
   direct callees, callees to depth N). The exit status is as before.

Guarded by `health/calleedepth_test.go` (fixture `health/testdata/calleedepth`):
`TestCalleeDepthOneIsTheOldListOnEveryFixture` (compares with a verbatim copy of the one-level algorithm for every
function of every fixture; watched red by making depth 1 follow two levels), `TestCalleeDepthChain` (0 copies at depth 1
and 2, 2 at 3), `TestCalleeDepthMethodChain`, `TestCalleeDepthMutualRecursion`, `TestCalleeDepthCountedOnceAtShallowest`,
`TestCalleeDepthBreadthFirstOrder`, `TestCalleeDepthRange`, `TestCostMutantsFollowTheDepth`,
`TestReachLabelsACalleeAtAnyDepth`.
Not verified: a real `health` run (no library was run); that the changed callee is on the path the harness exercises.
