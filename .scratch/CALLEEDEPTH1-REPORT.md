# CALLEEDEPTH1 report

Reading taken: depth>1 callee mutants are labelled by the same coverage lookup as depth 1 (reach.go looks up by file base name over the whole package), so no reach change was needed. `no_mutants_reason` is set whenever 0 copies were made (also without --callees, where it hints at the flags): a new field on an otherwise-unchanged empty report.

Report path /mnt/data/wave8/out/CALLEEDEPTH1-REPORT.md not used; this file is the committed report.

## Done
- `--callee-depth N` (1..4, default 1, implies --callees; error exit 2 otherwise; RunWith also errors). BFS, visited set, per-method receiver var. `callee_depth` on mutants (>1 only) and report (>1 only), `no_mutants_reason`, `noteCallees` "to depth N", CostMutantsDepth.
- Tests: engine/health/calleedepth_test.go (+ testdata/calleedepth), cmd/crbx-fz/health_callee_depth_test.go. Depth-1 identity is compared with a verbatim copy of the old algorithm on all functions of costfix, survclass, calleedepth and the mutate_test fixture. Red proof: making depth 1 follow two levels fails TestCalleeDepthChain, MethodChain, OneIsTheOldList.
- Docs: docs/runbooks/health-callee-depth.md, engine/README.md, invariant engine/INVARIANTS.d/health-callee-depth-depth1-unchanged-bfs-once.md.
- go vet, gofmt clean; `go test ./health ./cmd/...` passed.

## Reach at depth > 1
Works as at depth 1 (coverage of the package, keyed by file+position). Tested with a synthetic coverage profile only; not with a real seed run.

## Not verified
No real `health` run (rules). Whether the five other harnesses (h11,h12,h14,h18,h20) are empty for this cause: not checked. Whether callee changes at depth are on the path the harness exercises. Calls through interfaces, function values, other packages are not followed (as before). `--max` spreading over the larger list may drop deep copies.

PR number: TODO-ISSUE (no push/gh allowed).
