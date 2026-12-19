# health: `--callee-depth N`

`crbx-fz health --target ID --callees` changes the target and the same-package functions it calls directly. A target
that is a chain of thin wrappers (target -> a -> b, conditions only in b) therefore gets 0 copies and no control run.

```
crbx-fz health --target ID --callee-depth 3 [--cost-mutants] [--time 5s] [--max 20] [--json] DIR
```

- `--callee-depth N`: 1..4, default 1; anything else is a usage error (exit 2). `--callees` alone is depth 1 and gives
  exactly the list it always gave. `--callee-depth N` with N > 1 implies `--callees`.
- Breadth first: all functions called by the target (order of first call), then the functions they call, and so on to
  depth N. Each function is changed once, at the shallowest depth; the target is skipped; recursion is safe.
- A call counts as before: plain `f(...)`, or `r.m(...)` on the receiver variable of the method that holds the call
  (each visited method uses its own); same directory; no `_test.go`; not interfaces, function values or other packages.
- An explicit `--callee-depth` (any N, 1 included) orders the copies (target first, then callees by depth, file,
  position, operator) and `--max` keeps the first N, so raising the depth never changes the copies already picked; the
  JSON has a `selection` object. `--callees` alone keeps the old spread over the whole list. `--cost-mutants` takes the
  same depth (its copies are still spread). See `docs/runbooks/health-operators.md`.
- JSON: each copy found below depth 1 has `callee_depth` (omitted for the target's own and depth-1 copies); the report
  has `callee_depth` when N > 1. The note says `... that it calls directly` for 1 and `... to depth N` otherwise.
- No copy at all: the report has `no_mutants_reason` (e.g. "no logic operators in the target and in callees to depth 3");
  the exit status is unchanged (0, no control run, `mutants: 0`). Raise the depth or pick the function that holds the
  conditions as the target.
- Reach (`survived_reached` ...) is the line coverage of the seeds over the whole package, looked up by file and
  position, so it is labelled for a callee at any depth as it is at depth 1. It does not show that the seed reached the
  callee through the target's chain.

Pick the smallest depth that reaches the conditions: every level adds copies of code the harness may exercise only
weakly. Invariant: `engine/INVARIANTS.d/health-callee-depth-depth1-unchanged-bfs-once.md`.
