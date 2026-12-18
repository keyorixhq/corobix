# Runbook: health cost mutants, would a cost oracle notice a cost regression?

`crbx-fz health` changes code with logic operators (cmp-boundary, cmp-flip, cond-negate). `--cost-mutants` adds a
second family that leaves the result alone and makes the function do **extra work**, so the kill rate of cost
oracles (resguard, boundedwork, complexity, goroutine and disk checks) can be measured the way that of logic
oracles is. Default OFF: without the flag the output and the set of copies are unchanged.

**Isolated zone only.** The copies write temp files that are not removed, dial 127.0.0.1:9, leak goroutines and
allocate up to 256 MiB. Run in a throwaway container or VM with its own TMPDIR. On pve01 a health run needs the
owner's yes and `GATE=ALLOW`. This family has been tested on fixtures only; it has not been run on a real library.

```sh
crbx-fz health --target ID --cost-mutants [--callees] [--time 5s] [--max 20] [--json] DIR
```

| operator | what is inserted at the start of the function | needs |
|---|---|---|
| `cost-quad-time` | O(n^2) loop over the first `[]byte`/`string` parameter, result stored in a package-level sink | such a parameter |
| `cost-alloc` | `64 x len(input)` bytes (capped 256 MiB), every page touched, kept in the sink | such a parameter |
| `cost-alloc-quad` | `min(len(input)^2, 256 MiB)` bytes, kept in the sink | such a parameter |
| `cost-goroutine` | one goroutine per call, blocked forever | nothing |
| `cost-disk` | a temp file of `len(input)` bytes, not removed | such a parameter |
| `cost-net` | `net.DialTimeout("tcp", "127.0.0.1:9", 1s)`, error ignored | nothing |

A function without a named `[]byte`/`string` parameter gets goroutine and net only. With `--callees` the functions of
the same package that the target calls directly get the same set. `--max` caps the cost copies separately from the
logic ones. The code goes on the line of the opening brace, imports under aliases on the package line, the sink at the
end of the file; the copy goes through `go test -overlay` like every other.

## Reading the report

The cost copies are a class of their own: JSON `cost` = `{class:"cost", mutants, killed, survived, not_built,
inconclusive, by_operator:{op:{killed,survived,...}}, note}`, and each of them in `results` has `family:"cost"`. Text:
a "COST class" block after the logic report. Logic counts, kill rate and survivor classes never include them, and cost
survivors get no reach or survivor class.

* **killed** = a cost oracle of the harness fired (or the harness hung or crashed on the extra cost).
* **survived** = nothing noticed. A harness with only crash and logic oracles is EXPECTED to let all of them survive;
  that is not a defect of it. Judge only harnesses that are meant to bound cost.

## What it does not verify

That the extra work was big enough for the limit of a given oracle (it scales with the input; tiny seeds cost almost
nothing, so a survivor can be an input gap rather than an oracle gap); that fuzzing for `--time` reached a large
input; that a real regression looks like these synthetic ones; any run on a real library or on pve01.
